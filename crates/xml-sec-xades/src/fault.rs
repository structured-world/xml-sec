//! What a processing failure says: something about the document, that an
//! account is spent, or neither.
//!
//! A property that does not read is a finding the decision can go on without.
//! An exhausted budget, a changed document or a failing provider establishes
//! nothing about it, so every cause not named here as a fault of the document
//! stays an error of the operation.

mod evidence;
#[cfg(test)]
mod tests;

use crate::basic::{EnclosingError, TimestampCheckError, ValidationError};
use crate::decision::refuses_chain;
use crate::status::StatusError;
use crate::ts101903::Ts101903Error;
use crate::{CounterPathError, Error};
use core::convert::Infallible;
use structured_asn1::memory::MemoryError;
use structured_cms::content_source::ContentError;
use structured_cms::stream::StreamError;
use structured_cms::timestamp::{
    AuthorityError, CheckError, ImprintError, InfoCheckError, InfoError, ProfileCheckError,
    RecognitionError, SignatureError,
};
use structured_cms::{digest, ess, prepare as cms_prepare, verify};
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
use xml_sec::error::account_refusal;
use xml_sec::policy::PolicyViolation;
use xml_sec::xmldsig::cms::CmsProviderError;
use xml_sec::xmldsig::extension::TreeError;
use xml_sec::xmldsig::parse::ParseError;
use xml_sec::xmldsig::{DsigError, TransformError};

pub(crate) use evidence::{archived, credentials, participants};

type Node = NodeIdentity;

/// What one failure establishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The document is not what its format or the policy requires.
    Document,
    /// An execution account refused more work or storage.
    Account(MemoryError),
    /// The operation could not be completed for another reason.
    Operation,
}

impl Fault {
    /// `error` where it is a fault of the document exactly when `document`.
    fn of(document: bool, error: &(dyn core::error::Error + 'static)) -> Self {
        if document {
            Self::Document
        } else {
            account_refusal(error).map_or(Self::Operation, Self::Account)
        }
    }

    pub(crate) fn refusal(self) -> Option<MemoryError> {
        match self {
            Self::Account(refusal) => Some(refusal),
            Self::Document | Self::Operation => None,
        }
    }
}

impl ValidationError {
    /// Why an execution account refused more work or storage, when that is
    /// what stopped the validation.
    ///
    /// It says nothing about the signature: the same input can complete on a
    /// larger account. The account is the caller's, or the one certificate
    /// processing opens under the policy's X.509 limits.
    #[must_use]
    pub fn account_refusal(&self) -> Option<MemoryError> {
        evidence::validation(self).refusal()
    }

    /// Whether the document is what stopped the validation: it is not what
    /// its format requires, or uses what the policy refuses.
    ///
    /// Every other failure, a cryptographic provider's for example, says
    /// nothing about the document.
    #[must_use]
    pub fn is_document_fault(&self) -> bool {
        evidence::validation(self) == Fault::Document
    }
}

/// Whether `error` says that the qualifying properties, the timestamp tokens
/// or the validation data are not what their format requires.
pub(crate) fn is_unreadable(error: &ValidationError) -> bool {
    let fault = match error {
        ValidationError::Prepare(error) => preparation(error),
        ValidationError::Tokens(error) => tokens(error),
        ValidationError::Material(error) => values(error),
        ValidationError::Carried(error) => evidence::carried(&error.cause),
        ValidationError::Ts101903(error) => match &**error {
            Ts101903Error::Container(error) => container(error),
            Ts101903Error::Properties(error) => historical(error),
            Ts101903Error::Inventory(error) => inventory(error),
            _ => Fault::Operation,
        },
        _ => Fault::Operation,
    };
    fault == Fault::Document
}

/// Whether `error` says that a signed certificate reference does not read or
/// uses a digest the policy refuses.
pub(crate) fn is_reference_unusable<D, G>(
    error: &binary::Error<Error, certificate::DigestError<Error>, Node, D, G>,
) -> bool {
    encoded(error, certificate_digest) == Fault::Document
}

/// Whether `error` says that a `KeyInfo` value is not base64.
pub(crate) fn is_undecodable(error: &Error) -> bool {
    matches!(error, Error::Tree(TreeError::Base64(_)))
}

/// Whether `error` says that a countersignature does not sign the value of the
/// signature embedding it.
pub(crate) fn is_unbound_counter(error: &EnclosingError) -> bool {
    matches!(error, EnclosingError::Counter(error) if counter(error) == Fault::Document)
}

/// Whether `error` says that the token itself, or what its property stamps, is
/// not what the profile requires or uses what the policy refuses.
pub(crate) fn is_token_rejected(error: &TimestampCheckError) -> bool {
    timestamp(error) == Fault::Document
}

/// Whether `error` says that a status source itself cannot be assessed, as
/// opposed to a check that could not run.
pub(crate) fn is_status_unusable(error: &StatusError) -> bool {
    evidence::status(error) == Fault::Document
}

/// Whether `error` says that the policy refuses an algorithm or a key, as
/// opposed to a check that could not run.
fn is_refused(error: &DsigError) -> bool {
    match error {
        DsigError::Policy(violation) => refuses(violation),
        DsigError::AccountedPolicyAlgorithm { .. } => true,
        _ => false,
    }
}

fn refuses(violation: &PolicyViolation) -> bool {
    !matches!(violation, PolicyViolation::ResourceLimitExceeded { .. })
}

fn xml(error: &Error) -> Fault {
    let document = match error {
        Error::Tree(TreeError::Base64(_)) | Error::MalformedUri | Error::ProhibitedDigest => true,
        Error::Verification(error) => is_refused(error) || is_malformed(error),
        _ => false,
    };
    Fault::of(document, error)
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

fn encoding(error: &structured_asn1::Error) -> Fault {
    Fault::of(!error.is_resource(), error)
}

fn pkix(error: &structured_pkix::Error) -> Fault {
    Fault::of(!error.is_resource(), error)
}

fn message(error: &structured_cms::Error) -> Fault {
    Fault::of(!error.is_resource(), error)
}

fn access(error: &AccessError<Error, Node>) -> Fault {
    match error {
        AccessError::Xml(error) => xml(error),
        AccessError::Resource { cause, .. } => Fault::Account(*cause),
        AccessError::Changed { .. } => Fault::Operation,
    }
}

fn child(error: &ChildError<Error, Node>) -> Fault {
    match error {
        ChildError::Access(error) => access(error),
        ChildError::Text { .. } => Fault::Document,
    }
}

fn simple(error: &scalar::Error<Error, Node>) -> Fault {
    match error {
        scalar::Error::Access(error) => access(error),
        scalar::Error::Value { .. } => Fault::Document,
    }
}

fn property(error: &properties::Error<Error, Node>) -> Fault {
    use properties::Error as E;
    match error {
        E::Access(error) => access(error),
        E::Child(error) => child(error),
        E::Selection { .. } => Fault::Operation,
        E::Resource { cause, .. } => Fault::Account(*cause),
        _ => Fault::Document,
    }
}

fn input(error: &InputError<Error, Node>) -> Fault {
    match error {
        InputError::Access(error) => access(error),
        InputError::Child(error) => child(error),
        // A stamped object that was not supplied leaves the imprint unproven.
        InputError::Unavailable {
            cause: Error::Unavailable { .. },
            ..
        } => Fault::Document,
        InputError::Unavailable { cause, .. } => xml(cause),
        InputError::Resource { cause, .. } => Fault::Account(*cause),
        InputError::Receiver(_) | InputError::Foreign { .. } => Fault::Operation,
        _ => Fault::Document,
    }
}

fn validation_data(error: &validation::Error<Error, Node>) -> Fault {
    match error {
        validation::Error::Input(error) => input(error),
        validation::Error::Property(error) => property(error),
        _ => Fault::Document,
    }
}

fn container(error: &ContainerError<Error, Node>) -> Fault {
    match error {
        ContainerError::Access(error) => access(error),
        ContainerError::Child(error) => child(error),
        _ => Fault::Document,
    }
}

fn binding(error: &BindingError<Error, Node>) -> Fault {
    match error {
        BindingError::Access(error) => access(error),
        _ => Fault::Document,
    }
}

fn counter(error: &counter::Error<Error, Node>) -> Fault {
    match error {
        counter::Error::Input(error) => input(error),
        counter::Error::Binding(error) => binding(error),
    }
}

fn historical(error: &legacy::Error<Error, Node>) -> Fault {
    match error {
        legacy::Error::Binding(error) => binding(error),
        legacy::Error::Property(error) => property(error),
        legacy::Error::Serial(error) => simple(error),
    }
}

fn inventory(error: &legacy::ValidationError<Error, Node>) -> Fault {
    match error {
        legacy::ValidationError::Input(error) => input(error),
        legacy::ValidationError::Child(error) => historical(error),
    }
}

fn preparation(error: &prepare::Error<Error, Node>) -> Fault {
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
        E::Resource { cause, .. } => Fault::Account(*cause),
        E::Format(_) | E::Commitment(_) => Fault::Document,
    }
}

/// A binary value, whose own `callback` causes the caller classifies.
fn encoded<C, D, G>(
    error: &binary::Error<Error, C, Node, D, G>,
    callback: impl FnOnce(&C) -> Fault,
) -> Fault {
    match error {
        binary::Error::UnknownEncoding { .. } | binary::Error::UnsupportedEncoding { .. } => {
            Fault::Document
        }
        binary::Error::ReaderCreation { cause, .. } => Fault::of(false, cause),
        binary::Error::Access { cause, .. } => access(cause),
        binary::Error::Callback { cause, .. } => callback(cause),
    }
}

fn certificate_digest(error: &certificate::DigestError<Error>) -> Fault {
    match error {
        certificate::DigestError::Provider(error) => xml(error),
        certificate::DigestError::Resource(cause) => Fault::Account(*cause),
        _ => Fault::Operation,
    }
}

fn tokens<D, G>(error: &TokenPipelineError<Error, Infallible, Node, D, G>) -> Fault {
    use TokenPipelineError as E;
    match error {
        E::Access(error) => access(error),
        E::Encoding(error) => encoded(error, |never| match *never {}),
        E::Reader { cause, .. } => encoding(cause),
        E::Token { cause, .. } => message(cause),
        E::Foreign { .. } => Fault::Operation,
        E::Resource { cause, .. } => Fault::Account(*cause),
        E::Visitor(never) => match *never {},
    }
}

fn values<D, G>(error: &PipelineError<Error, Infallible, Node, D, G>) -> Fault {
    use PipelineError as E;
    match error {
        E::Access(error) => access(error),
        E::Property(error) => property(error),
        E::Validation(error) => validation_data(error),
        E::Retain { cause, .. } => match cause {
            RetainError::Access(error) => access(error),
            RetainError::Name { .. } => Fault::Document,
            RetainError::HeaderIndex { .. } => Fault::Operation,
        },
        E::Parse(located) => match &located.value {
            Cause::Encoding(error) => encoding(error),
            Cause::Pki(error) => pkix(error),
            Cause::Empty { .. } | Cause::Trailing { .. } => Fault::Document,
        },
        E::Foreign { .. } => Fault::Operation,
        E::Resource { cause, .. } => Fault::Account(*cause),
        E::Visitor(never) => match *never {},
    }
}

fn provider(error: &CmsProviderError) -> Fault {
    let document = match error {
        CmsProviderError::Policy(violation) => refuses(violation),
        CmsProviderError::Certificate(error) => refuses_chain(error),
        CmsProviderError::Digest(error) => is_refused(error),
        _ => false,
    };
    Fault::of(document, error)
}

fn cms_digest(error: &digest::DigestError<CmsProviderError>) -> Fault {
    match error {
        digest::DigestError::Processing(error) => message(error),
        digest::DigestError::Callback(error) => provider(error),
        _ => Fault::Operation,
    }
}

fn token_signature(error: &SignatureError<CmsProviderError>) -> Fault {
    match error {
        SignatureError::Processing(error)
        | SignatureError::Preparation(cms_prepare::PrepareError::Processing(error))
        | SignatureError::Admission(verify::CheckError::Processing(error)) => message(error),
        SignatureError::Preparation(cms_prepare::PrepareError::Callback { source, .. })
        | SignatureError::Admission(verify::CheckError::Callback(source)) => provider(source),
        SignatureError::Pass(error) => token_pass(error),
        _ => Fault::Operation,
    }
}

/// The pass over the signed attributes ran on bytes already read, so none of
/// its failures is the document's.
fn token_pass(
    error: &verify::PassError<structured_cms::octets::SourceError, CmsProviderError>,
) -> Fault {
    use structured_cms::octets::SourceError;
    let fault = match error {
        StreamError::Source(SourceError::Processing(error)) | StreamError::Processing(error) => {
            message(error)
        }
        StreamError::Callback(verify::CheckError::Processing(error)) => message(error),
        StreamError::Callback(verify::CheckError::Callback(error)) => provider(error),
        _ => Fault::Operation,
    };
    fault.refusal().map_or(Fault::Operation, Fault::Account)
}

fn information(
    error: &InfoCheckError<InputError<Error, Node>, CmsProviderError, Infallible>,
) -> Fault {
    match error {
        InfoCheckError::Nonconforming { .. } => Fault::Document,
        InfoCheckError::Processing(error)
        | InfoCheckError::Provenance(error)
        | InfoCheckError::Imprint(
            ImprintError::Processing(error) | ImprintError::Pass(StreamError::Processing(error)),
        ) => message(error),
        InfoCheckError::Signature(error) => token_signature(error),
        InfoCheckError::Ess(error) => match error {
            ess::BindingError::Processing(error) => message(error),
            ess::BindingError::Callback { source, .. } => provider(source),
            ess::BindingError::Digest { source, .. } => cms_digest(source),
            ess::BindingError::Pass { source, .. } => match source {
                StreamError::Processing(error) => message(error),
                StreamError::Callback(error) => cms_digest(error),
                StreamError::Source(_) => Fault::Operation,
            },
            ess::BindingError::LostRequest(_) => Fault::Operation,
        },
        InfoCheckError::Imprint(
            ImprintError::Digest(error) | ImprintError::Pass(StreamError::Callback(error)),
        ) => cms_digest(error),
        InfoCheckError::Imprint(ImprintError::Pass(StreamError::Source(error))) => input(error),
        // What the token or the certificate says wrong is an answer of these
        // two checks; their errors are of the check itself.
        InfoCheckError::Authority(AuthorityError { cause: error, .. })
        | InfoCheckError::Recognition(RecognitionError::Processing(error)) => message(error)
            .refusal()
            .map_or(Fault::Operation, Fault::Account),
        _ => Fault::Operation,
    }
}

fn timestamp(error: &TimestampCheckError) -> Fault {
    let error = match error {
        timestamp::CheckError::Input(error) => return input(error),
        timestamp::CheckError::TokenIndex { .. } => return Fault::Operation,
        timestamp::CheckError::Token(error) => error,
    };
    encoded(error, |cause| match cause {
        binary::TokenError::Processing(error) => message(error),
        binary::TokenError::Callback(ProfileCheckError::Common(error)) => match error {
            CheckError::Nonconforming { .. } => Fault::Document,
            CheckError::Information(ContentError::Callback {
                source: InfoError::Callback(error),
                ..
            }) => information(error),
            CheckError::Identifier(structured_cms::directory::Error::Resource(cause)) => {
                Fault::Account(*cause)
            }
            CheckError::Processing(error)
            | CheckError::Identifier(structured_cms::directory::Error::Processing(error))
            | CheckError::Information(
                ContentError::Processing(error)
                | ContentError::Decoding { source: error, .. }
                | ContentError::Callback {
                    source: InfoError::Processing(error),
                    ..
                },
            ) => message(error),
            _ => Fault::Operation,
        },
        binary::TokenError::Callback(ProfileCheckError::Profile { source, .. }) => {
            match &source.cause {
                timestamp::DigestError::Prohibited { .. } => Fault::Document,
                timestamp::DigestError::Resource { cause, .. } => Fault::Account(*cause),
            }
        }
    })
}

/// Why the path of a countersignature was not supplied.
fn counter_path(error: CounterPathError) -> Fault {
    match error {
        CounterPathError::Missing(_) => Fault::Operation,
        CounterPathError::Resource(cause) => Fault::Account(cause),
    }
}
