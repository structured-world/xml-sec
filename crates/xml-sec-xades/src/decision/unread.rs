//! The parts of a signature that do not read, each with its place and cause.

#[cfg(test)]
mod tests;

use crate::Error;
use crate::basic::ValidationError;
use crate::fault::is_unreadable;
use crate::ts101903::Ts101903Error;
use core::convert::Infallible;
use structured_asn1::memory::{Memory, MemoryReservation, OwnedVec};
use structured_xades::material::PipelineError;
use structured_xades::prepare;
use structured_xades::timestamp::{CarriedError, TokenPipelineError};
use xml_sec::document::{DocumentIdentity, NodeIdentity};

/// A part of a signature the decision goes on without, because it does not
/// read.
#[derive(Debug)]
pub struct UnreadPart {
    node: NodeIdentity,
    token: Option<usize>,
    cause: ValidationError,
    /// For what the cause takes beside this value.
    _paid: MemoryReservation,
}

impl UnreadPart {
    /// The element it is, or is in: an encapsulated value or token, a property,
    /// the `QualifyingProperties` whose timestamps are known by name alone, or
    /// the signature whose properties do not read as a whole. For character
    /// data between properties it is the text node.
    #[must_use]
    pub fn node(&self) -> NodeIdentity {
        self.node
    }

    /// For an encapsulated timestamp token, or a value one carries, the
    /// position of the token among all encapsulated ones of the signature, those
    /// that read included. None for anything else, an `XMLTimeStamp` too.
    #[must_use]
    pub fn token(&self) -> Option<usize> {
        self.token
    }

    /// Why it does not read. For a value a token carries this is
    /// [`ValidationError::Carried`], whose origin has the position of the value
    /// among those of its token.
    #[must_use]
    pub fn cause(&self) -> &ValidationError {
        &self.cause
    }
}

/// What the allocation of `cause` takes, for the kinds [`is_unreadable`] admits.
fn allocation(cause: &ValidationError) -> usize {
    match cause {
        ValidationError::Prepare(cause) => size_of_val(&**cause),
        ValidationError::Tokens(cause) => size_of_val(&**cause),
        ValidationError::Material(cause) => size_of_val(&**cause),
        ValidationError::Carried(cause) => size_of_val(&**cause),
        ValidationError::Ts101903(cause) => size_of_val(&**cause),
        _ => 0,
    }
}

/// The most that [`allocation`] is.
const NEXT: usize = {
    let sizes = [
        size_of::<prepare::Error<Error, NodeIdentity>>(),
        size_of::<TokenPipelineError<Error, Infallible, NodeIdentity, DocumentIdentity, u64>>(),
        size_of::<PipelineError<Error, Infallible, NodeIdentity, DocumentIdentity, u64>>(),
        size_of::<CarriedError<NodeIdentity, DocumentIdentity, u64>>(),
        size_of::<Ts101903Error>(),
    ];
    let (mut most, mut index) = (0, 0);
    while index < sizes.len() {
        if sizes[index] > most {
            most = sizes[index];
        }
        index += 1;
    }
    most
};

/// Every such part, in the order they were found.
pub(super) struct Unread {
    parts: OwnedVec<UnreadPart>,
    /// For the next cause, which is boxed where it arises: before it is known
    /// whether it is one to go on without.
    _next: MemoryReservation,
}

impl Unread {
    pub(super) fn none(memory: &Memory) -> Result<Self, ValidationError> {
        Ok(Self {
            parts: memory.vector().into_owned(),
            _next: memory.reserve(NEXT).map_err(Error::from)?,
        })
    }

    pub(super) fn parts(&self) -> &[UnreadPart] {
        &self.parts
    }

    /// Go on without the part at `node` if `error` says that it does not read;
    /// any other error stops the operation.
    pub(super) fn leave_out(
        &mut self,
        node: NodeIdentity,
        error: ValidationError,
    ) -> Result<(), ValidationError> {
        self.add(node, None, error)
    }

    /// [`Self::leave_out`] for the encapsulated token at `position`, whose
    /// element is `node`, or for a value it carries.
    pub(super) fn leave_out_token(
        &mut self,
        node: NodeIdentity,
        position: usize,
        error: ValidationError,
    ) -> Result<(), ValidationError> {
        self.add(node, Some(position), error)
    }

    fn add(
        &mut self,
        node: NodeIdentity,
        token: Option<usize>,
        cause: ValidationError,
    ) -> Result<(), ValidationError> {
        if !is_unreadable(&cause) {
            return Err(cause);
        }
        // Until here the space for the next cause covered this one. With its
        // own it can stay, and that space is free again.
        let size = allocation(&cause);
        debug_assert!(size <= NEXT);
        let paid = self.parts.memory().reserve(size).map_err(Error::from)?;
        let part = UnreadPart {
            node,
            token,
            cause,
            _paid: paid,
        };
        Ok(self.parts.try_push(part).map_err(Error::from)?)
    }
}
