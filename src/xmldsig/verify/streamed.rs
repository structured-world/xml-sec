//! Verifies a signature while its document is read.
//!
//! The signature element is held whole and verified as a small document inside
//! the tags of the elements around it. Only what its References cover outside
//! of it is digested from the reading.

use super::{DsigError, SignatureSelection, VerifyContext};
use crate::XmlBackend;
use crate::xml::dom::ParseError;
use crate::xmldsig::streamed::{NotStreamable, StreamedInput, StreamedVerification};

pub(super) fn verify(
    ctx: &VerifyContext<'_>,
    input: StreamedInput<'_>,
) -> Result<StreamedVerification, DsigError> {
    ctx.policy.validate()?;
    ctx.policy.signature_constraints.require_targets(false)?;
    let backend = ctx.xml_backend;
    if !backend.is_available() {
        return Err(ParseError::BackendUnavailable { backend }.into());
    }
    if let SignatureSelection::Exact(_) = ctx.signature_selection {
        return Err(NotStreamable::NodeSelection.into());
    }
    #[cfg(feature = "xml-backend-xmloxide")]
    if backend == XmlBackend::Xmloxide {
        return reading::verify(&super::with_validation_time(ctx), input.within());
    }
    #[cfg(not(feature = "xml-backend-xmloxide"))]
    let (_, XmlBackend::Xmloxide | XmlBackend::Roxmltree | XmlBackend::Differential) =
        (input, backend);
    Err(NotStreamable::Backend(backend).into())
}

#[cfg(feature = "xml-backend-xmloxide")]
mod reading;
