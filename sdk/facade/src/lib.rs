#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod validator;

/// The contract a format outside this crate implements.
pub use signature_sdk_contracts as contracts;
pub use signature_sdk_contracts::ades::{
    AnchorRecognition, Axes, Baseline, Chain, Constraints, Context, Coverage, Covered,
    CustomFinding, Decision, Diagnostic, Element, Elements, Indication, Integrity, Level, Missing,
    Object, ObjectState, Qualification, Report, Responder, SignatureReport, Stage, Stamped, Status,
    SubIndication, Timestamp, TimestampAuthority, TimestampState, Trust, TrustAnchor,
    TrustRecognition, Utc, temporal,
};
pub use signature_sdk_contracts::memory::{Memory, MemoryAccount, MemoryError, Work};
pub use signature_sdk_contracts::{Cancellation, Cause, Detached, Error, Evidence, FormatId};
/// The `XAdES` format, for a validator with a policy or a provider of its own.
#[cfg(feature = "xades")]
pub use signature_sdk_xades as xades;
#[cfg(all(feature = "xades", feature = "rustcrypto"))]
pub use signature_sdk_xades::RustCryptoProvider;
#[cfg(feature = "xades")]
pub use signature_sdk_xades::{CryptoProvider, PolicyProfile};
pub use validator::{SignedInput, Validation, Validator};
