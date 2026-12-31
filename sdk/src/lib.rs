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
mod error;
pub mod format;
mod operation;
mod request;
mod validator;
#[cfg(feature = "xades")]
pub mod xades;

pub use ades::{
    AnchorRecognition, Axes, Baseline, Chain, Constraints, Coverage, Covered, CustomFinding,
    Decision, Diagnostic, Element, Elements, Indication, Integrity, Level, Missing, Object,
    ObjectState, Qualification, Report, Responder, SignatureReport, Stage, Stamped, Status,
    SubIndication, Timestamp, TimestampAuthority, TimestampState, Trust, TrustAnchor,
    TrustRecognition, Utc, temporal,
};
pub use error::{Cause, Error};
pub use format::FormatId;
pub use operation::Cancellation;
pub use request::{Detached, Evidence};
pub use structured_asn1::memory::{Memory, MemoryAccount, MemoryError, OwnedText, OwnedVec, Work};
pub use validator::{SignedInput, Validation, Validator};
#[cfg(all(feature = "xades", feature = "rustcrypto"))]
pub use xades::RustCryptoProvider;
#[cfg(feature = "xades")]
pub use xades::{CryptoProvider, PolicyProfile};
