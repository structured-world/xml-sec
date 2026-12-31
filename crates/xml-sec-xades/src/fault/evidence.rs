//! The failures of a whole validation, down to the shared evidence stages.
//!
//! Each is an error of the validation; what it says about the document is for
//! a caller that goes on with the other signatures.

use super::{
    Fault, Node, access, binding, certificate_digest, container, counter, counter_path, encoded,
    encoding, historical, input, inventory, message, pkix, preparation, property, provider, simple,
    timestamp, tokens, values, xml,
};
use crate::Error;
use crate::basic::{CounterError, EnclosingError, ValidationError};
use crate::decision::refuses_chain;
use crate::status::StatusError;
use crate::ts101903::Ts101903Error;
use core::convert::Infallible;
use structured_asn1::memory::MemoryError;
use structured_cms::content_source::ContentError;
use structured_cms::timestamp::InfoError;
use structured_ltv::baseline::{ArchiveCensusError, TimeError};
use structured_ltv::material::{
    ArchiveError, CoverageError, IncorporationError, IndexError, ParticipantArchiveError,
};
use structured_ltv::pki::{
    AuthorityClosureError, CrlBindingError, CrlCoverageError, OcspBindingError,
    ParticipantClosureError, ParticipantError, ResponderError, StatusCensusError,
    TimestampBindingError, UsesError,
};
use structured_ltv::source::ScopeError;
use structured_ltv::timestamp::{ObligationError, SignatureTimeError, TemporalError};
use structured_xades::counter::WalkError;
use structured_xades::hashes::HashError;
use structured_xades::material::{
    self, ConditionalError, ExclusivityError, HistoricalError, HistoricalTimestampError,
    TimestampPlacementError,
};
use structured_xades::pki::CounterSelectionError;
use structured_xades::prepare::{FieldError, UriError};
use structured_xades::renewed::{self, SourceError};
use structured_xades::timestamp::{CarriedCause, CounterTimestampError, RequirementError};
use structured_xades::validation::ReferenceFieldError;
use structured_xades::{
    attributes, baseline, certificate, credential, digest, header, identifier, legacy, policy,
    properties, timestamp as stamping,
};
use xml_sec::document::DocumentIdentity;

pub(super) fn validation(error: &ValidationError) -> Fault {
    use ValidationError as E;
    match error {
        E::Adapter(error) => xml(error),
        E::Prepare(error) => preparation(error),
        E::Enclosing(error) => match &**error {
            EnclosingError::Access(error) => access(error),
            EnclosingError::Container(error) => container(error),
            EnclosingError::Binding(error) => binding(error),
            EnclosingError::Counter(error) => counter(error),
        },
        E::Fields(error) => fields(error),
        E::Counters(error) => counters(error),
        E::Hashes(error) => match &**error {
            HashError::Access(error) => access(error),
            HashError::Resource { cause, .. } => Fault::Account(*cause),
            _ => Fault::Operation,
        },
        E::Certificate(error) => match &**error {
            certificate::CheckError::Access(error) => access(error),
            certificate::CheckError::Digest(error) => encoded(error, certificate_digest),
            certificate::CheckError::ForbiddenCertificateUri { .. } => Fault::Document,
            certificate::CheckError::ForeignCatalogue { .. } => Fault::Operation,
        },
        E::Basic(error) => basic(error),
        E::Operation(error) => encoding(error),
        E::Level(_) | E::Placement(_) | E::OtherPolicy => Fault::Operation,
        E::Stamps(error) => match &**error {
            CounterTimestampError::Input(error) => input(error),
            CounterTimestampError::Property(error) => property(error),
            CounterTimestampError::Binding(error) => binding(error),
        },
        E::Tokens(error) => tokens(error),
        E::Material(error) => values(error),
        E::TokenInfo(error) => match &**error {
            ContentError::Processing(error)
            | ContentError::Decoding { source: error, .. }
            | ContentError::Callback {
                source: InfoError::Processing(error),
                ..
            } => message(error),
            ContentError::Callback {
                source: InfoError::Callback(never),
                ..
            } => match *never {},
        },
        E::Token(error) => Fault::of(false, error),
        E::Timestamp(error) => timestamp(error),
        E::Time(error) | E::TimestampBinding(TimestampBindingError::Temporal(error)) => {
            temporal(*error)
        }
        E::TimestampBinding(TimestampBindingError::Resource(cause)) => Fault::Account(*cause),
        E::Requirements(error) => match &**error {
            RequirementError::Input(error) => input(error),
            RequirementError::Coverage(stamping::CoverageError::Access(error)) => access(error),
            RequirementError::Coverage(stamping::CoverageError::Resource { cause, .. }) => {
                Fault::Account(*cause)
            }
            RequirementError::Selection(error) => coverage(error),
            _ => Fault::Operation,
        },
        E::Obligation(error) => obligation(error),
        E::Timing(error) => match error {
            TimeError::Scope(error) | TimeError::Signature(SignatureTimeError::Scope(error)) => {
                scope(error)
            }
            TimeError::Signature(SignatureTimeError::Time { cause, .. }) => temporal(*cause),
            TimeError::Resource { cause, .. } => Fault::Account(*cause),
            _ => Fault::Operation,
        },
        E::Credentials(error) => credential(error),
        E::Participants(error) => match error {
            ParticipantError::Obligation(error) => obligation(error),
            ParticipantError::Scope(error) => scope(error),
            ParticipantError::Resource { cause, .. } => Fault::Account(*cause),
            _ => Fault::Operation,
        },
        E::Carried(error) => carried(&error.cause),
        E::Index(error) => index(error),
        E::Status(error) => status(error),
        E::Closure(error) => match error {
            ParticipantClosureError::Scope(error) => scope(error),
            ParticipantClosureError::Authority(error) => closure(error),
            ParticipantClosureError::Resource(cause) => Fault::Account(*cause),
            _ => Fault::Operation,
        },
        E::Archives(error) => match error {
            ArchiveCensusError::Scope(error) => scope(error),
            ArchiveCensusError::Resource { cause, .. } => Fault::Account(*cause),
            _ => Fault::Operation,
        },
        E::Renewal(error) => renewal(error),
        E::Ts101903(error) => ts101903(error),
    }
}

/// The revocation material inside a timestamp token.
pub(super) fn carried(cause: &CarriedCause) -> Fault {
    match cause {
        CarriedCause::Encoding(error) => encoding(error),
        CarriedCause::Cms(error) => message(error),
        CarriedCause::Pkix(error) => pkix(error),
        CarriedCause::Resource(cause) => Fault::Account(*cause),
    }
}

/// The checks of the participants' material, whose cause borrows from them.
pub(crate) fn participants(error: &material::CheckError<'_, '_, Error, Node>) -> Fault {
    match error {
        material::CheckError::Conditional(ConditionalError::Index(error))
        | material::CheckError::Presence(IncorporationError::Index(error))
        | material::CheckError::Exclusive(ExclusivityError::Index(error)) => index(error),
        material::CheckError::Conditional(ConditionalError::Property(error)) => property(error),
        material::CheckError::Uses(error) => uses(error),
        material::CheckError::Exclusive(ExclusivityError::Resource { cause, .. }) => {
            Fault::Account(*cause)
        }
        material::CheckError::Exclusive(ExclusivityError::Certificate { cause, .. }) => pkix(cause),
        material::CheckError::Timestamp(error) => placed(error),
        _ => Fault::Operation,
    }
}

/// The checks of the credentials' material.
pub(crate) fn credentials<P>(error: &material::credentials::Error<Error, P, Node>) -> Fault {
    use material::credentials::Error as E;
    match error {
        E::Access(error) => access(error),
        E::Obligation(error) => obligation(error),
        E::Index(error) => index(error),
        E::Archive(error) => archive(error),
        E::Resource { cause, .. } => Fault::Account(*cause),
        _ => Fault::Operation,
    }
}

/// The participants' material before one archive timestamp.
pub(crate) fn archived(error: &ParticipantArchiveError<Node>) -> Fault {
    match error {
        ParticipantArchiveError::Foreign { .. } => Fault::Operation,
        ParticipantArchiveError::Material(error) => archive(error),
        ParticipantArchiveError::Resource { cause, .. } => Fault::Account(*cause),
    }
}

fn attribute(error: &attributes::Error<Error, Node>) -> Fault {
    match error {
        attributes::Error::Access(error) => access(error),
        attributes::Error::Scalar(error) => simple(error),
        attributes::Error::Foreign => Fault::Operation,
        _ => Fault::Document,
    }
}

fn identified(error: &identifier::CheckError<Error, Node>) -> Fault {
    use identifier::MeaningError;
    match error {
        identifier::CheckError::Structure(error) => property(error),
        identifier::CheckError::Scalar(error) => simple(error),
        identifier::CheckError::Meaning(MeaningError::Access(error)) => access(error),
        identifier::CheckError::Meaning(MeaningError::Oid { cause, .. }) => encoding(cause),
        identifier::CheckError::Meaning(_) => Fault::Document,
    }
}

fn fields(error: &FieldError<Error, Node, DocumentIdentity, u64>) -> Fault {
    match error {
        FieldError::Attributes(error) => attribute(error),
        FieldError::Uri(error) => match error {
            UriError::Access(error) => access(error),
            UriError::Structure(error)
            | UriError::Policy(policy::SyntaxError::Structure(error)) => property(error),
            UriError::Identifier(error)
            | UriError::Policy(policy::SyntaxError::Identifier(error)) => identified(error),
            UriError::Scalar(error) | UriError::Policy(policy::SyntaxError::Scalar(error)) => {
                simple(error)
            }
        },
        FieldError::ValidationReference(error) => match error {
            ReferenceFieldError::Access(error)
            | ReferenceFieldError::Binary { cause: error, .. } => access(error),
            ReferenceFieldError::Scalar(error) => simple(error),
            ReferenceFieldError::Resource { cause, .. } => Fault::Account(*cause),
            ReferenceFieldError::Foreign { .. } => Fault::Operation,
            _ => Fault::Document,
        },
        FieldError::Time(properties::ClaimedTimeError::Access(error)) => access(error),
        FieldError::Time(properties::ClaimedTimeError::Foreign { .. })
        | FieldError::UnprovenTime { .. } => Fault::Operation,
    }
}

fn counters(error: &CounterError) -> Fault {
    match error {
        WalkError::Access(error) | WalkError::Visitor(CounterSelectionError::Access(error)) => {
            access(error)
        }
        WalkError::Container(error) => container(error),
        WalkError::Property(error) | WalkError::Visitor(CounterSelectionError::Property(error)) => {
            property(error)
        }
        WalkError::Counter(error) => counter(error),
        WalkError::Resource { cause, .. } => Fault::Account(*cause),
        WalkError::Visitor(CounterSelectionError::Binding(error)) => binding(error),
        WalkError::Visitor(CounterSelectionError::Selection { cause, .. }) => counter_path(*cause),
        WalkError::Visitor(_) => Fault::Operation,
    }
}

fn basic(error: &baseline::BasicError<Error, Node, DocumentIdentity, u64>) -> Fault {
    use baseline::BasicError as E;
    match error {
        E::Foreign { .. } => Fault::Operation,
        E::Access(error) => access(error),
        E::Attributes(error) => attribute(error),
        E::Inclusion(error) => encoded(error, |header::InclusionError(cause)| {
            Fault::Account(*cause)
        }),
        E::Hint(error) => encoded(error, |cause| match cause {
            certificate::IssuerError::Encoding(error) => encoding(error),
            certificate::IssuerError::Reading(error) => message(error),
            certificate::IssuerError::Trailing { .. } => Fault::Document,
            _ => Fault::Operation,
        }),
        E::Resource { cause, .. } => Fault::Account(*cause),
    }
}

fn credential(error: &credential::Error<Error, Infallible, Node>) -> Fault {
    match error {
        credential::Error::Access(error) => access(error),
        credential::Error::Resource { cause, .. } => Fault::Account(*cause),
        credential::Error::Foreign { .. } => Fault::Operation,
        credential::Error::Provider { cause, .. } => match *cause {},
        _ => Fault::Document,
    }
}

fn temporal(error: TemporalError) -> Fault {
    match error {
        TemporalError::Resource(cause) => Fault::Account(cause),
        // The token states a time outside the period the UTC table covers.
        TemporalError::Uncertain(_) => Fault::Document,
    }
}

fn scope(error: &ScopeError<Node>) -> Fault {
    match error {
        ScopeError::Changed { .. } => Fault::Operation,
        ScopeError::Resource { cause, .. } => Fault::Account(*cause),
    }
}

fn obligation(error: &ObligationError<Node>) -> Fault {
    match error {
        ObligationError::Scope(error) => scope(error),
        ObligationError::Foreign { .. } => Fault::Operation,
    }
}

fn index(error: &IndexError<Node>) -> Fault {
    match error {
        IndexError::Scope(error) => scope(error),
        IndexError::Foreign { .. } => Fault::Operation,
        IndexError::Resource { cause, .. } => Fault::Account(*cause),
    }
}

fn coverage(error: &CoverageError<Node>) -> Fault {
    match error {
        CoverageError::Scope(error) => scope(error),
        CoverageError::Resource { cause, .. } => Fault::Account(*cause),
        CoverageError::Foreign { .. } => Fault::Operation,
    }
}

fn archive(error: &ArchiveError<Node>) -> Fault {
    match error {
        ArchiveError::Index(error) => index(error),
        ArchiveError::Coverage(error) => coverage(error),
        ArchiveError::NotArchive { .. } => Fault::Operation,
    }
}

fn closure(error: &AuthorityClosureError) -> Fault {
    match error {
        AuthorityClosureError::Resource(cause) => Fault::Account(*cause),
        _ => Fault::Operation,
    }
}

fn uses(error: &UsesError<Node>) -> Fault {
    match error {
        UsesError::Scope(error) => scope(error),
        UsesError::Foreign => Fault::Operation,
        UsesError::Closure(error) => closure(error),
    }
}

fn placed(error: &TimestampPlacementError<Node>) -> Fault {
    match error {
        TimestampPlacementError::Scope => Fault::Operation,
        TimestampPlacementError::Index(error) => index(error),
        TimestampPlacementError::Uses(error) => uses(error),
    }
}

pub(crate) fn status(error: &StatusError) -> Fault {
    match error {
        StatusError::Pkix(error) | StatusError::Responder(ResponderError::Name(error)) => {
            pkix(error)
        }
        StatusError::Verification(cause) => Fault::of(refuses_chain(cause), error),
        StatusError::Digest(error) => provider(error),
        StatusError::Adapter(error) => xml(error),
        StatusError::CrlBinding(error)
        | StatusError::CrlCoverage(CrlCoverageError::Source { cause: error, .. }) => match error {
            CrlBindingError::Resource(cause) => Fault::Account(*cause),
            CrlBindingError::Name(error) => pkix(error),
            // Its time is outside the period the UTC table covers.
            CrlBindingError::Time(_) => Fault::Document,
            _ => Fault::Operation,
        },
        StatusError::OcspBinding(OcspBindingError::IssuerKeyUnstated)
        | StatusError::Responder(ResponderError::Time(_)) => Fault::Document,
        StatusError::OcspBinding(OcspBindingError::Resource(cause))
        | StatusError::Responder(ResponderError::Resource(cause))
        | StatusError::Census(StatusCensusError::Resource(cause)) => Fault::Account(*cause),
        _ => Fault::Operation,
    }
}

fn renewal(error: &renewed::CheckError<Error, Error, Node, DocumentIdentity, u64>) -> Fault {
    use renewed::CheckError as E;
    match error {
        E::Access(error)
        | E::Digest {
            cause: digest::Error::Source(SourceError::Access(error)),
            ..
        } => access(error),
        E::Property(error) => property(error),
        E::Binary(error) => encoded(error, |cause: &MemoryError| Fault::Account(*cause)),
        E::Provider { cause, .. }
        | E::Digest {
            cause:
                digest::Error::Provider(cause)
                | digest::Error::Source(SourceError::Unavailable { cause, .. }),
            ..
        } => xml(cause),
        E::Digest {
            cause: digest::Error::Resource(cause),
            ..
        }
        | E::Resource { cause, .. } => Fault::Account(*cause),
        E::Digest {
            cause: digest::Error::Stream(error),
            ..
        } => message(error),
        E::Digest { .. } | E::Incomplete(_) => Fault::Operation,
    }
}

fn ts101903(error: &Ts101903Error) -> Fault {
    use Ts101903Error as E;
    match error {
        E::Container(error) => container(error),
        E::Properties(error) => historical(error),
        E::Signer(error) => match error {
            legacy::SignerError::Access(error) => access(error),
            legacy::SignerError::Embedded(error) => {
                encoded(error, |cause: &MemoryError| Fault::Account(*cause))
            }
            legacy::SignerError::Digest(error) => encoded(error, certificate_digest),
        },
        E::Inventory(error) => inventory(error),
        E::Credentials(error) => match error {
            legacy::CredentialError::Property(error) => property(error),
            legacy::CredentialError::Check(error) => credential(error),
        },
        E::Incorporation(error) => match error {
            HistoricalError::Uses(error) => uses(error),
            HistoricalError::Presence(IncorporationError::Index(error)) => index(error),
            HistoricalError::Archive { .. } | HistoricalError::Presence(_) => Fault::Operation,
        },
        E::TimestampMaterial(error) => match error {
            HistoricalTimestampError::Material(error) => placed(error),
            HistoricalTimestampError::Coverage(error) => coverage(error),
            HistoricalTimestampError::Archive { .. } => Fault::Operation,
        },
        E::NotAdmitted(_) => Fault::Operation,
    }
}
