//! Which failures are facts about the document, and which stopped the check.
//!
//! A property that does not read is a finding the decision can go on without.
//! An exhausted budget, a changed document or a failing provider establishes
//! nothing about it, so every cause not named here as a fault of the document
//! stays an error of the operation.

use super::chains::refuses_chain;
use crate::Error;
use crate::basic::{EnclosingError, TimestampCheckError, ValidationError};
use crate::ts101903::Ts101903Error;
use structured_cms::content_source::ContentError;
use structured_cms::directory;
use structured_cms::stream::StreamError;
use structured_cms::timestamp::{
    CheckError, ImprintError, InfoCheckError, InfoError, ProfileCheckError, SignatureError,
};
use structured_cms::{digest, prepare as cms_prepare, verify};
use structured_xades::binding::BindingError;
use structured_xades::commitment::AssociationError;
use structured_xades::container::ContainerError;
use structured_xades::format::{CoverageError, FormatError};
use structured_xades::material::{Cause, PipelineError, RetainError};
use structured_xades::prepare;
use structured_xades::timestamp::{self, InputError, TokenPipelineError};
use structured_xades::xml::{AccessError, ChildError};
use structured_xades::{binary, certificate, counter, legacy, properties, scalar, validation};
use xml_sec::c14n::C14nError;
use xml_sec::document::NodeIdentity;
use xml_sec::policy::PolicyViolation;
use xml_sec::xmldsig::cms::CmsProviderError;
use xml_sec::xmldsig::extension::TreeError;
use xml_sec::xmldsig::parse::ParseError;
use xml_sec::xmldsig::{DsigError, TransformError};

type Node = NodeIdentity;

/// Whether `error` says that the qualifying properties, the timestamp tokens
/// or the validation data are not what their format requires.
pub(super) fn is_unreadable(error: &ValidationError) -> bool {
    match error {
        ValidationError::Prepare(error) => preparation(error),
        ValidationError::Tokens(error) => tokens(error),
        ValidationError::Material(error) => values(error),
        ValidationError::Ts101903(error) => match &**error {
            Ts101903Error::Container(error) => container(error),
            Ts101903Error::Properties(error) => historical(error),
            Ts101903Error::Inventory(error) => match error {
                legacy::ValidationError::Input(error) => input(error),
                legacy::ValidationError::Child(error) => historical(error),
            },
            _ => false,
        },
        _ => false,
    }
}

/// Whether `error` says that a signed certificate reference does not read or
/// uses a digest the policy refuses.
pub(super) fn is_reference_unusable<D, G>(
    error: &binary::Error<Error, certificate::DigestError<Error>, Node, D, G>,
) -> bool {
    encoded(
        error,
        |cause| matches!(cause, certificate::DigestError::Provider(error) if xml(error)),
    )
}

/// Whether `error` says that a `KeyInfo` value is not base64.
pub(super) fn is_undecodable(error: &Error) -> bool {
    matches!(error, Error::Tree(TreeError::Base64(_)))
}

/// Whether `error` says that a countersignature does not sign the value of the
/// signature embedding it.
pub(super) fn is_unbound_counter(error: &EnclosingError) -> bool {
    let EnclosingError::Counter(error) = error else {
        return false;
    };
    match error {
        counter::Error::Input(error) => input(error),
        counter::Error::Binding(BindingError::Access(error)) => access(error),
        counter::Error::Binding(_) => true,
    }
}

/// Whether `error` says that the policy refuses an algorithm or a key, as
/// opposed to a check that could not run.
pub(super) fn is_refused(error: &DsigError) -> bool {
    match error {
        DsigError::Policy(violation) => refuses(violation),
        DsigError::AccountedPolicyAlgorithm { .. } => true,
        _ => false,
    }
}

fn refuses(violation: &PolicyViolation) -> bool {
    !matches!(violation, PolicyViolation::ResourceLimitExceeded { .. })
}

fn xml(error: &Error) -> bool {
    match error {
        Error::Tree(TreeError::Base64(_)) | Error::MalformedUri | Error::ProhibitedDigest => true,
        Error::Verification(error) => is_refused(error) || is_malformed(error),
        _ => false,
    }
}

/// Whether `error` says that a reference, transform or canonicalization the
/// document writes does not read, or names what nothing here implements.
fn is_malformed(error: &DsigError) -> bool {
    let canonical = |error: &C14nError| {
        matches!(
            error,
            C14nError::RelativeNamespace | C14nError::UnsupportedAlgorithm(_)
        )
    };
    match error {
        DsigError::Canonicalization(error) => canonical(error),
        DsigError::ParseManifestReference(error) => match error {
            ParseError::Policy(violation) => refuses(violation),
            ParseError::Transform(error) => match error {
                TransformError::Policy(violation) => refuses(violation),
                TransformError::C14n(error) => canonical(error),
                TransformError::UnsupportedTransform(_)
                | TransformError::AccountedUnsupportedTransform(_)
                | TransformError::Base64(_) => true,
                _ => false,
            },
            ParseError::Certificate(_) | ParseError::Provider(_) => false,
            _ => true,
        },
        _ => false,
    }
}

fn access(error: &AccessError<Error, Node>) -> bool {
    matches!(error, AccessError::Xml(error) if xml(error))
}

fn child(error: &ChildError<Error, Node>) -> bool {
    match error {
        ChildError::Access(error) => access(error),
        ChildError::Text { .. } => true,
    }
}

fn property(error: &properties::Error<Error, Node>) -> bool {
    use properties::Error as E;
    match error {
        E::Access(error) => access(error),
        E::Child(error) => child(error),
        E::Selection { .. } | E::Resource { .. } => false,
        _ => true,
    }
}

fn input(error: &InputError<Error, Node>) -> bool {
    match error {
        InputError::Access(error) => access(error),
        InputError::Child(error) => child(error),
        // A stamped object that was not supplied leaves the imprint unproven.
        InputError::Unavailable { cause, .. } => {
            matches!(cause, Error::Unavailable { .. }) || xml(cause)
        }
        InputError::Receiver(_) | InputError::Resource { .. } | InputError::Foreign { .. } => false,
        _ => true,
    }
}

fn validation_data(error: &validation::Error<Error, Node>) -> bool {
    match error {
        validation::Error::Input(error) => input(error),
        validation::Error::Property(error) => property(error),
        _ => true,
    }
}

fn container(error: &ContainerError<Error, Node>) -> bool {
    match error {
        ContainerError::Access(error) => access(error),
        ContainerError::Child(error) => child(error),
        _ => true,
    }
}

fn binding(error: &BindingError<Error, Node>) -> bool {
    match error {
        BindingError::Access(error) => access(error),
        _ => true,
    }
}

fn historical(error: &legacy::Error<Error, Node>) -> bool {
    match error {
        legacy::Error::Binding(error) => binding(error),
        legacy::Error::Property(error) => property(error),
        legacy::Error::Serial(scalar::Error::Access(error)) => access(error),
        legacy::Error::Serial(scalar::Error::Value { .. }) => true,
    }
}

fn preparation(error: &prepare::Error<Error, Node>) -> bool {
    use prepare::Error as E;
    match error {
        E::Format(CoverageError::Access(error)) | E::Access(error) => access(error),
        E::Container(error) => container(error),
        E::Binding(error) => binding(error),
        E::Property(error)
        | E::Format(CoverageError::Format(FormatError::Property(error)))
        | E::Commitment(AssociationError::Property(error)) => property(error),
        E::Format(CoverageError::Processing(error))
        | E::Commitment(AssociationError::Processing(error)) => xml(error),
        E::Timestamp(error) => input(error),
        E::Validation(error) => validation_data(error),
        E::Resource { .. } => false,
        E::Format(_) | E::Commitment(_) => true,
    }
}

/// A binary value, whose own `callback` causes the caller classifies.
fn encoded<C, D, G>(
    error: &binary::Error<Error, C, Node, D, G>,
    callback: impl FnOnce(&C) -> bool,
) -> bool {
    match error {
        binary::Error::UnknownEncoding { .. } | binary::Error::UnsupportedEncoding { .. } => true,
        binary::Error::ReaderCreation { .. } => false,
        binary::Error::Access { cause, .. } => access(cause),
        binary::Error::Callback { cause, .. } => callback(cause),
    }
}

fn tokens<D, G>(error: &TokenPipelineError<Error, core::convert::Infallible, Node, D, G>) -> bool {
    use TokenPipelineError as E;
    match error {
        E::Access(error) => access(error),
        E::Encoding(error) => encoded(error, |never| match *never {}),
        E::Reader { cause, .. } => !cause.is_resource(),
        E::Token { cause, .. } => !cause.is_resource(),
        E::Foreign { .. } | E::Resource { .. } => false,
        E::Visitor(never) => match *never {},
    }
}

fn values<D, G>(error: &PipelineError<Error, core::convert::Infallible, Node, D, G>) -> bool {
    use PipelineError as E;
    match error {
        E::Access(error) => access(error),
        E::Property(error) => property(error),
        E::Validation(error) => validation_data(error),
        E::Retain { cause, .. } => match cause {
            RetainError::Access(error) => access(error),
            RetainError::Name { .. } => true,
            RetainError::HeaderIndex { .. } => false,
        },
        E::Parse(located) => match &located.value {
            Cause::Encoding(error) => !error.is_resource(),
            Cause::Pki(error) => !error.is_resource(),
            Cause::Empty { .. } | Cause::Trailing { .. } => true,
        },
        E::Foreign { .. } | E::Resource { .. } => false,
        E::Visitor(never) => match *never {},
    }
}

fn provider(error: &CmsProviderError) -> bool {
    match error {
        CmsProviderError::Policy(violation) => refuses(violation),
        CmsProviderError::Certificate(error) => refuses_chain(error),
        CmsProviderError::Digest(error) => is_refused(error),
        _ => false,
    }
}

fn cms_digest(error: &digest::DigestError<CmsProviderError>) -> bool {
    match error {
        digest::DigestError::Processing(error) => !error.is_resource(),
        digest::DigestError::Callback(error) => provider(error),
        _ => false,
    }
}

fn token_signature(error: &SignatureError<CmsProviderError>) -> bool {
    match error {
        SignatureError::Processing(error)
        | SignatureError::Preparation(cms_prepare::PrepareError::Processing(error))
        | SignatureError::Admission(verify::CheckError::Processing(error)) => !error.is_resource(),
        SignatureError::Preparation(cms_prepare::PrepareError::Callback { source, .. })
        | SignatureError::Admission(verify::CheckError::Callback(source)) => provider(source),
        _ => false,
    }
}

fn information(
    error: &InfoCheckError<InputError<Error, Node>, CmsProviderError, core::convert::Infallible>,
) -> bool {
    match error {
        InfoCheckError::Nonconforming { .. } => true,
        InfoCheckError::Processing(error) | InfoCheckError::Provenance(error) => {
            !error.is_resource()
        }
        InfoCheckError::Signature(error) => token_signature(error),
        InfoCheckError::Imprint(ImprintError::Processing(error)) => !error.is_resource(),
        InfoCheckError::Imprint(ImprintError::Digest(error)) => cms_digest(error),
        InfoCheckError::Imprint(ImprintError::Pass(error)) => match error {
            StreamError::Source(error) => input(error),
            StreamError::Callback(error) => cms_digest(error),
            StreamError::Processing(error) => !error.is_resource(),
        },
        _ => false,
    }
}

/// Whether `error` says that the token itself, or what its property stamps, is
/// not what the profile requires or uses what the policy refuses.
pub(super) fn is_token_rejected(error: &TimestampCheckError) -> bool {
    let error = match error {
        timestamp::CheckError::Input(error) => return input(error),
        timestamp::CheckError::TokenIndex { .. } => return false,
        timestamp::CheckError::Token(error) => error,
    };
    encoded(error, |cause| match cause {
        binary::TokenError::Processing(error) => !error.is_resource(),
        binary::TokenError::Callback(ProfileCheckError::Common(error)) => match error {
            CheckError::Nonconforming { .. } => true,
            CheckError::Information(ContentError::Callback {
                source: InfoError::Callback(error),
                ..
            }) => information(error),
            CheckError::Processing(error)
            | CheckError::Identifier(directory::Error::Processing(error))
            | CheckError::Information(
                ContentError::Processing(error)
                | ContentError::Decoding { source: error, .. }
                | ContentError::Callback {
                    source: InfoError::Processing(error),
                    ..
                },
            ) => !error.is_resource(),
            _ => false,
        },
        binary::TokenError::Callback(ProfileCheckError::Profile { source, .. }) => {
            matches!(source.cause, timestamp::DigestError::Prohibited { .. })
        }
    })
}
