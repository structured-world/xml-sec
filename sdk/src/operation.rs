//! One running operation: its account and its cancellation.

use core::sync::atomic::{AtomicBool, Ordering};

use structured_asn1::memory::Work;

use crate::Error;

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
