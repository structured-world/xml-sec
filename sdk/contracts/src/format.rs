//! What a signature format implements.

use alloc::boxed::Box;
use core::fmt;

use structured_asn1::memory::Work;

use crate::{Cause, Error, Operation, Request};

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

/// A signature format that recognizes its documents.
///
/// `W` is the account an operation runs on, `C` what documents are validated
/// against and `R` the report; the SDK composes formats that agree on all
/// three.
pub trait Format<W: Work, C: ?Sized, R> {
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
    ) -> Result<Recognition<BoxedDocument<'d, W, C, R>>, Error>;
}

/// A document of a format known only at run time.
pub type BoxedDocument<'d, W, C, R> = Box<dyn Document<W, C, R> + 'd>;

/// A recognized document.
pub trait Document<W: Work, C: ?Sized, R> {
    /// Validate every signature of the document in `context`. A document
    /// without signatures has a report that says so.
    ///
    /// # Errors
    /// What kept the validation from completing. An invalid signature is part
    /// of the report.
    fn validate(
        &self,
        context: &C,
        request: &Request<'_>,
        operation: &Operation<'_, W>,
    ) -> Result<R, Error>;
}
