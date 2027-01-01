//! Each cause keeps its kind at every depth it can arrive from: a finding
//! about the signature, a mechanism this build lacks, or neither.

use alloc::string::String;

use structured_asn1::memory::MemoryError;
use xml_sec::xmldsig::caller::CallerTransformError;

use super::*;

fn algorithm() -> PolicyViolation {
    PolicyViolation::Algorithm {
        operation: "verification",
        algorithm: "urn:weak".into(),
    }
}

fn limit() -> PolicyViolation {
    PolicyViolation::ResourceLimitExceeded {
        resource: "references",
        maximum: 1,
    }
}

fn unsupported() -> TransformError {
    TransformError::UnsupportedTransform("urn:unknown".into())
}

#[test]
fn a_policy_refusal_is_the_same_finding_wherever_it_is_raised() {
    for error in [
        DsigError::Policy(algorithm()),
        DsigError::ParseSignedInfo(ParseError::Policy(algorithm())),
        DsigError::ParseSignedInfo(ParseError::Transform(TransformError::Policy(algorithm()))),
        DsigError::Reference(ReferenceProcessingError::Policy(algorithm())),
        DsigError::Reference(ReferenceProcessingError::Transform(TransformError::Policy(
            algorithm(),
        ))),
        DsigError::Crypto(SignatureVerificationError::KeyPolicy(algorithm())),
        DsigError::KeyEstablishment(KeyEstablishmentError::Policy(algorithm())),
        DsigError::KeyResolution(KeyResolutionError::Chain(X509ChainError::Policy(
            algorithm(),
        ))),
        DsigError::KeyResolution(KeyResolutionError::Chain(X509ChainError::KeyPolicy {
            position: 1,
            source: algorithm(),
        })),
    ] {
        assert_eq!(
            refusal_finding(&error),
            Some(CryptoConstraintsFailureNoPoe),
            "{error:?}"
        );
    }
}

#[test]
fn a_refused_transform_is_no_cryptographic_constraint() {
    let error = DsigError::Policy(PolicyViolation::Algorithm {
        operation: "verification transform",
        algorithm: "http://www.w3.org/TR/1999/REC-xslt-19991116".into(),
    });
    assert_eq!(refusal_finding(&error), Some(SigConstraintsFailure));
}

#[test]
fn a_limit_a_provider_or_an_account_says_nothing_about_the_signature() {
    let failed = || ProviderError::KeyNotExportable;
    for error in [
        DsigError::SharedExecution(MemoryError::WorkExceeded),
        DsigError::Policy(limit()),
        DsigError::ParseKeyInfo(ParseError::Policy(limit())),
        DsigError::Reference(ReferenceProcessingError::SharedExecution(
            MemoryError::LimitExceeded,
        )),
        DsigError::Reference(ReferenceProcessingError::Transform(TransformError::Policy(
            limit(),
        ))),
        DsigError::Provider(failed()),
        DsigError::Provider(ProviderError::Resource(MemoryError::OutOfMemory)),
        DsigError::ParseSignedInfo(ParseError::Provider(failed())),
        DsigError::KeyResolution(KeyResolutionError::SystemTime),
        DsigError::KeyResolution(KeyResolutionError::Chain(
            X509ChainError::Provider(failed()),
        )),
        DsigError::KeyResolution(KeyResolutionError::Chain(X509ChainError::Policy(limit()))),
        DsigError::Reference(ReferenceProcessingError::Transform(TransformError::Caller(
            CallerTransformError {
                algorithm: "urn:caller".into(),
                reason: "its service is down".into(),
                exceeded: None,
            },
        ))),
        DsigError::Reference(ReferenceProcessingError::Transform(
            TransformError::CallerShape {
                algorithm: "urn:caller".into(),
            },
        )),
        // The caller's own transform cannot run on this element or on this
        // representation of the document.
        DsigError::Reference(ReferenceProcessingError::Transform(
            TransformError::CallerUnavailable {
                algorithm: "urn:caller".into(),
            },
        )),
        DsigError::Reference(ReferenceProcessingError::Transform(
            TransformError::CallerNodeSetUnavailable {
                algorithm: "urn:caller".into(),
            },
        )),
        DsigError::InvalidRequest { reason: "none" },
    ] {
        assert_eq!(refusal_finding(&error), None, "{error:?}");
    }
}

#[test]
fn a_path_check_that_did_not_finish_says_nothing_about_the_signer() {
    use structured_pkix::path::Truncation;
    use structured_pkix::temporal::Uncertainty;
    // No other certificate would help: a larger limit or the caller's own UTC
    // facts would.
    for error in [
        X509ChainError::PathIncomplete(Truncation::Depth),
        X509ChainError::PathIncomplete(Truncation::Paths),
        X509ChainError::DepthExceeded(4),
        X509ChainError::InvalidDepth,
        X509ChainError::MissingUtcFacts,
        X509ChainError::CrlTimeUncertain {
            index: 0,
            reason: Uncertainty::OutsideCoverage,
        },
    ] {
        let error = DsigError::KeyResolution(KeyResolutionError::Chain(error));
        assert_eq!(refusal_finding(&error), None, "{error:?}");
    }
}

#[test]
fn a_mechanism_this_build_lacks_is_not_a_failed_signature() {
    let uri = || String::from("urn:unknown");
    let chain = |error| DsigError::KeyResolution(KeyResolutionError::Chain(error));
    for error in [
        DsigError::ParseSignedInfo(ParseError::UnsupportedAlgorithm { uri: uri() }),
        DsigError::ParseSignedInfo(ParseError::Transform(unsupported())),
        DsigError::Reference(ReferenceProcessingError::Transform(unsupported())),
        DsigError::Canonicalization(C14nError::UnsupportedAlgorithm(uri())),
        DsigError::Crypto(SignatureVerificationError::UnsupportedCurve),
        DsigError::Provider(ProviderError::Unsupported {
            operation: xml_sec::provider::ProviderOperation::Digest,
            algorithm: None,
        }),
        // The digest of an `X509Digest`: no certificate supplied would help.
        DsigError::KeyResolution(KeyResolutionError::UnsupportedDigestAlgorithm(uri())),
        // Nor another certificate, where a signature of the path is not one
        // this build checks.
        chain(X509ChainError::UnsupportedSignature(1)),
        chain(X509ChainError::UnsupportedSignatureAlgorithm { oid: uri() }),
        chain(X509ChainError::Provider(ProviderError::Unsupported {
            operation: xml_sec::provider::ProviderOperation::Verify,
            algorithm: None,
        })),
    ] {
        assert_eq!(refusal_finding(&error), Some(UNSUPPORTED), "{error:?}");
    }
}

#[test]
fn a_document_fault_names_the_block_it_stops() {
    for (error, finding) in [
        (
            DsigError::MissingElement {
                element: "SignedInfo",
            },
            FormatFailure,
        ),
        (
            DsigError::ParseSignedInfo(ParseError::InvalidStructure("order".into())),
            FormatFailure,
        ),
        (
            DsigError::KeyResolution(KeyResolutionError::InvalidCertificate),
            NoSigningCertificateFound,
        ),
        (
            DsigError::Policy(PolicyViolation::KeyTrust { reason: "source" }),
            NoSigningCertificateFound,
        ),
        (
            DsigError::Reference(ReferenceProcessingError::UriDereference(
                TransformError::InvalidFragment,
            )),
            SignedDataNotFound,
        ),
        (
            DsigError::Policy(PolicyViolation::Uri {
                operation: "verification",
                reason: "class",
            }),
            SigConstraintsFailure,
        ),
    ] {
        assert_eq!(refusal_finding(&error), Some(finding), "{error:?}");
    }
}
