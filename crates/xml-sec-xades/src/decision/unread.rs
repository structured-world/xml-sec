//! The parts of a signature that do not read, each with its place and cause.

use crate::Error;
use crate::basic::ValidationError;
use crate::fault::is_unreadable;
use structured_asn1::memory::{Memory, MemoryReservation, OwnedVec};
use xml_sec::document::NodeIdentity;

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

/// Every such part, in the order they were found.
pub(super) struct Unread {
    parts: OwnedVec<UnreadPart>,
}

impl Unread {
    pub(super) fn none(memory: &Memory) -> Self {
        Self {
            parts: memory.vector().into_owned(),
        }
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
        // Any other part is an XML node, which takes more than its cause. A
        // token can carry a value that does not read in every few octets.
        let size = match &cause {
            ValidationError::Carried(cause) => size_of_val(&**cause),
            _ => 0,
        };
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
