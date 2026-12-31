//! The contract between the signature SDK and its signature formats.
//!
//! An application does not use this crate directly: it calls the
//! `signature-sdk` crate. A crate that adds a signature format implements
//! [`Format`] and [`Document`]; the SDK then composes it with the others and
//! needs no change of its own.
//!
//! The crate contains no format and no validation. With the `ades` feature it
//! also names what every `AdES` format is validated with and answers with; that
//! module takes the ETSI EN 319 102-1 terms from `structured-ltv` instead of
//! defining them again.
//!
//! Nothing here reads a clock, a file or the network.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

#[cfg(feature = "ades")]
pub mod ades;
mod error;
mod format;
mod operation;
mod request;

pub use error::{Cause, Error};
pub use format::{BoxedDocument, Document, Format, FormatId, Recognition};
pub use operation::{Cancellation, Operation};
pub use request::{Detached, Evidence, Request};
/// The memory and work account every operation runs on.
pub use structured_asn1::memory;
