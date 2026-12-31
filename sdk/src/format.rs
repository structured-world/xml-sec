//! What a signature format implements, in this crate or in another one.
//!
//! A crate that adds a format depends on this one without its default
//! features, which leaves out every built-in format, and implements two
//! traits: [`Format`] recognizes and reads a document, [`Document`] validates
//! what was read. [`Validator::with_format`](crate::Validator::with_format)
//! composes the format with the others.

use alloc::boxed::Box;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use structured_asn1::memory::Work;

pub use crate::ades::SignatureParts;
use crate::{Cause, Error, Report, Trust};

/// Whether the caller still wants the answer.
pub trait Cancellation {
    /// Whether to stop at the next checkpoint.
    fn is_cancelled(&self) -> bool;
}

/// Cancelled once the flag is set.
impl Cancellation for AtomicBool {
    fn is_cancelled(&self) -> bool {
        self.load(Ordering::Relaxed)
    }
}

/// What an operation runs with.
///
/// The cancellation belongs to this operation alone: another one on the same
/// account goes on.
pub struct Operation<'o, W: Work> {
    work: &'o W,
    cancellation: Option<&'o dyn Cancellation>,
}

impl<'o, W: Work> Operation<'o, W> {
    /// An operation on `work` that stops when `cancellation`, if any, says so.
    #[must_use]
    pub fn new(work: &'o W, cancellation: Option<&'o dyn Cancellation>) -> Self {
        Self { work, cancellation }
    }

    /// The account of the operation.
    #[must_use]
    pub fn work(&self) -> &'o W {
        self.work
    }

    /// Where the operation may stop. A format calls it before each part of its
    /// work; a call already running is not interrupted.
    ///
    /// # Errors
    /// [`Error::Cancelled`] once the caller cancelled.
    pub fn checkpoint(&self) -> Result<(), Error> {
        match self.cancellation {
            Some(cancellation) if cancellation.is_cancelled() => Err(Error::Cancelled),
            _ => Ok(()),
        }
    }
}

/// One signed object that is not inside the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detached<'r> {
    /// Its name, as the signature refers to it.
    pub name: &'r str,
    /// Its bytes.
    pub bytes: &'r [u8],
}

/// Certificates and revocation data the caller obtained itself, all DER. They
/// add to what the document carries and establish no trust.
#[derive(Debug, Clone, Copy, Default)]
pub struct Evidence<'r> {
    /// Certificates a path may use.
    pub certificates: &'r [&'r [u8]],
    /// Certificate revocation lists.
    pub crls: &'r [&'r [u8]],
    /// `OCSPResponse` values.
    pub ocsp_responses: &'r [&'r [u8]],
}

/// The request of one validation.
#[derive(Debug, Clone, Copy)]
pub struct Request<'r> {
    /// The current time of the validation, in seconds since 1970 UTC.
    pub at: i64,
    /// The signed objects outside the document.
    pub detached: &'r [Detached<'r>],
    /// Further evidence.
    pub evidence: Evidence<'r>,
}

/// The name of a signature format, such as `xades`. The set is open: a format
/// crate names its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FormatId(&'static str);

impl FormatId {
    /// The format named `name`.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        Self(name)
    }

    /// The name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for FormatId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

/// Whether a document is of one format.
pub enum Recognition<T> {
    /// It is not.
    No,
    /// It is, and was read. It need not be signed.
    Recognized(T),
    /// It has the marks of the format and does not read as it.
    Unreadable(Cause),
}

/// A signature format that recognizes its documents, under the policy it was
/// made with. `W` is the account an operation runs on.
pub trait Format<W: Work> {
    /// The format's name.
    fn id(&self) -> FormatId;

    /// Read `input` if it is of this format. The document read is the one
    /// that is validated, so no byte is parsed again.
    ///
    /// # Errors
    /// Only what stopped the operation itself, such as [`Error::Resource`]
    /// and [`Error::Cancelled`]; a document that does not read is
    /// [`Recognition::Unreadable`].
    fn recognize<'d>(
        &'d self,
        input: &'d [u8],
        operation: &Operation<'_, W>,
    ) -> Result<Recognition<BoxedDocument<'d, W>>, Error>;
}

/// A document of a format known only at run time.
pub type BoxedDocument<'d, W> = Box<dyn Document<W> + 'd>;

/// A recognized document.
pub trait Document<W: Work> {
    /// Validate every signature of the document against `trust`. A document
    /// without signatures has a report that says so.
    ///
    /// # Errors
    /// What kept the validation from completing. An invalid signature is part
    /// of the report.
    fn validate(
        &self,
        trust: &Trust,
        request: &Request<'_>,
        operation: &Operation<'_, W>,
    ) -> Result<Report, Error>;
}
