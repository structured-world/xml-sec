//! Finds the exhausted memory account behind an operation's error.

use core::error::Error;
use structured_asn1::memory::{MemoryError, OwnedText};
use structured_asn1::{ErrorCode, Limit};

use crate::xml::dom::ParseError;

/// Why an execution account refused more work or storage, when that is what
/// stopped the operation that returned `error`.
///
/// The refusal is looked for through the whole chain of causes. It says
/// nothing about the document: the same input can complete on a larger
/// account. `None` is any other failure, a policy limit included.
///
/// The account is the caller's, or one an operation opens itself under a
/// policy limit, as certificate processing does.
///
/// # Examples
/// ```
/// use structured_asn1::memory::MemoryError;
/// use xml_sec::xmldsig::DsigError;
///
/// let spent = DsigError::from(MemoryError::WorkExceeded);
/// assert_eq!(xml_sec::error::account_refusal(&spent), Some(MemoryError::WorkExceeded));
/// let absent = DsigError::MissingElement { element: "Signature" };
/// assert_eq!(xml_sec::error::account_refusal(&absent), None);
/// ```
#[must_use]
pub fn account_refusal(error: &(dyn Error + 'static)) -> Option<MemoryError> {
    let mut cause = Some(error);
    while let Some(error) = cause {
        if let Some(refusal) = own_refusal(error) {
            return Some(refusal);
        }
        cause = error.source();
    }
    None
}

/// The refusal `error` itself states, apart from its causes.
fn own_refusal(error: &(dyn Error + 'static)) -> Option<MemoryError> {
    type Lexical = crate::xml_input::lexical::Error<OwnedText, MemoryError>;

    if let Some(error) = error.downcast_ref::<MemoryError>() {
        return Some(*error);
    }
    if let Some(error) = error.downcast_ref::<structured_asn1::Error>() {
        return encoding_refusal(error.code());
    }
    if let Some(error) = error.downcast_ref::<structured_pkix::Error>() {
        return certificate_refusal(error.code());
    }
    #[cfg(feature = "cms")]
    if let Some(error) = error.downcast_ref::<structured_cms::Error>() {
        return match error.code() {
            structured_cms::ErrorCode::Encoding(code) => encoding_refusal(code),
            structured_cms::ErrorCode::Pkix(code) => certificate_refusal(code),
            _ => None,
        };
    }
    if let Some(ParseError::SharedExecution(error)) = error.downcast_ref() {
        return Some(*error);
    }
    if let Some(Lexical::Resource(error)) = error.downcast_ref() {
        return Some(*error);
    }
    #[cfg(feature = "xml-backend-roxmltree")]
    {
        type Parsed = alloc::boxed::Box<crate::parser_roxmltree::Error<OwnedText>>;
        if let Some(error) = error.downcast_ref::<Parsed>()
            && let crate::parser_roxmltree::Error::SharedExecution(error) = **error
        {
            return Some(error);
        }
    }
    None
}

fn certificate_refusal(code: structured_pkix::ErrorCode) -> Option<MemoryError> {
    match code {
        structured_pkix::ErrorCode::Encoding(code) => encoding_refusal(code),
        _ => None,
    }
}

fn encoding_refusal(code: ErrorCode) -> Option<MemoryError> {
    match code {
        ErrorCode::LimitExceeded(Limit::Memory) => Some(MemoryError::LimitExceeded),
        ErrorCode::LimitExceeded(Limit::Work) => Some(MemoryError::WorkExceeded),
        ErrorCode::AllocatorExhausted => Some(MemoryError::OutOfMemory),
        ErrorCode::CapacityOverflow => Some(MemoryError::CapacityOverflow),
        _ => None,
    }
}
