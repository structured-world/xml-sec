//! What a signature format implements, in this crate or in another one.
//!
//! A crate that adds a format depends on this one without its default
//! features, which leaves out every built-in format, and implements two
//! traits: [`Format`] recognizes and reads a document, [`Document`] validates
//! what was read. [`Validator::with_format`](crate::Validator::with_format)
//! composes the format with the others.

use alloc::boxed::Box;
use core::fmt;

use structured_asn1::memory::Work;

pub use crate::ades::SignatureParts;
pub use crate::operation::Operation;
pub use crate::request::Request;
use crate::{Cause, Error, Report, Trust};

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
