//! What the refusal of a signature before its value was checked says about it.

use structured_ltv::validation::{Custom, SubIndication};
use xml_sec::c14n::C14nError;
use xml_sec::error::account_refusal;
use xml_sec::key_establishment::KeyEstablishmentError;
use xml_sec::policy::PolicyViolation;
use xml_sec::provider::ProviderError;
use xml_sec::xmldsig::parse::ParseError;
use xml_sec::xmldsig::{
    DsigError, KeyResolutionError, ReferenceProcessingError, SignatureVerificationError,
    TransformError, X509ChainError,
};

use SubIndication::{
    CryptoConstraintsFailureNoPoe, FormatFailure, NoSigningCertificateFound, SigConstraintsFailure,
    SignedDataNotFound,
};

/// A mechanism this build does not compute, which is no finding of Table 6.
const UNSUPPORTED: SubIndication = SubIndication::Custom(Custom::UnsupportedAlgorithm);

/// The finding of ETSI EN 319 102-1 V1.4.1 that `error` amounts to, for a
/// signature the `XMLDSig` processing refused before it checked the value, so
/// that [`decide`](crate::decide) has nothing to decide on.
///
/// `None` when the refusal says nothing about the signature: an exhausted
/// account or limit, a failing provider, or a request that contradicts itself
/// or lacks facts about UTC.
#[must_use]
pub fn refusal_finding(error: &DsigError) -> Option<SubIndication> {
    if account_refusal(error).is_some() {
        return None;
    }
    match error {
        DsigError::Policy(violation) => policy(violation),
        DsigError::AccountedPolicyAlgorithm { operation, .. } => Some(algorithm(operation)),
        DsigError::Provider(error) => provider(error),
        DsigError::KeyEstablishment(error) => match error {
            KeyEstablishmentError::Structure(_) => Some(FormatFailure),
            KeyEstablishmentError::Policy(violation) => policy(violation),
            KeyEstablishmentError::Provider(error) => provider(error),
        },
        DsigError::KeyResolution(error) => key(error),
        DsigError::ParseSignedInfo(error)
        | DsigError::ParseKeyInfo(error)
        | DsigError::ParseManifestReference(error) => parse(error),
        DsigError::Reference(error) => reference(error),
        DsigError::Canonicalization(error) => Some(canonical(error)),
        DsigError::Crypto(error) => match error {
            SignatureVerificationError::UnsupportedAlgorithm { .. }
            | SignatureVerificationError::UnsupportedCurve => Some(UNSUPPORTED),
            SignatureVerificationError::KeyPolicy(violation) => policy(violation),
            _ => Some(FormatFailure),
        },
        // §5.3.4 step 1: the signature cannot be processed.
        DsigError::MissingElement { .. }
        | DsigError::InvalidStructure { .. }
        | DsigError::OperationPlan(_)
        | DsigError::SignatureValueBase64(_) => Some(FormatFailure),
        _ => None,
    }
}

/// An algorithm the policy refuses for `operation`: a cryptographic constraint
/// with no proof of an earlier time, unless it is a transform, which is a
/// constraint on what the signature covers (§5.2.8).
fn algorithm(operation: &str) -> SubIndication {
    if operation.ends_with("transform") {
        SigConstraintsFailure
    } else {
        CryptoConstraintsFailureNoPoe
    }
}

fn policy(violation: &PolicyViolation) -> Option<SubIndication> {
    match violation {
        PolicyViolation::Algorithm { operation, .. } => Some(algorithm(operation)),
        PolicyViolation::KeySize { .. } | PolicyViolation::HmacOutputLength { .. } => {
            Some(CryptoConstraintsFailureNoPoe)
        }
        // §5.3.4 step 2: no source the policy accepts identifies the signer.
        PolicyViolation::KeyTrust { .. } => Some(NoSigningCertificateFound),
        // Conformance to a signature profile is signature acceptance (§5.2.8)
        // and not format checking (§5.2.2 NOTE).
        PolicyViolation::SignatureProfile { .. }
        | PolicyViolation::EmptyDigestInput
        | PolicyViolation::XmlInput { .. }
        | PolicyViolation::Uri { .. } => Some(SigConstraintsFailure),
        PolicyViolation::InvalidKeyMaterial { .. } => Some(FormatFailure),
        _ => None,
    }
}

fn provider(error: &ProviderError) -> Option<SubIndication> {
    matches!(error, ProviderError::Unsupported { .. }).then_some(UNSUPPORTED)
}

fn key(error: &KeyResolutionError) -> Option<SubIndication> {
    match error {
        // The path was not checked to its end: a limit stopped it, or the
        // caller's own facts about UTC did not reach. Another certificate
        // would not help.
        KeyResolutionError::SystemTime
        | KeyResolutionError::Chain(
            X509ChainError::PathIncomplete(_)
            | X509ChainError::DepthExceeded(_)
            | X509ChainError::InvalidDepth
            | X509ChainError::MissingUtcFacts
            | X509ChainError::CrlTimeUncertain { .. },
        ) => None,
        KeyResolutionError::Chain(X509ChainError::Provider(error)) => provider(error),
        KeyResolutionError::UnsupportedDigestAlgorithm(_)
        | KeyResolutionError::Chain(
            X509ChainError::UnsupportedSignature(_)
            | X509ChainError::UnsupportedSignatureAlgorithm { .. },
        ) => Some(UNSUPPORTED),
        KeyResolutionError::Chain(
            X509ChainError::Policy(violation)
            | X509ChainError::KeyPolicy {
                source: violation, ..
            },
        ) => policy(violation),
        _ => Some(NoSigningCertificateFound),
    }
}

fn parse(error: &ParseError) -> Option<SubIndication> {
    match error {
        ParseError::Policy(violation) => policy(violation),
        ParseError::Provider(error) => provider(error),
        ParseError::UnsupportedAlgorithm { .. }
        | ParseError::AccountedUnsupportedAlgorithm { .. } => Some(UNSUPPORTED),
        ParseError::Transform(error) => transform(error, FormatFailure),
        _ => Some(FormatFailure),
    }
}

fn reference(error: &ReferenceProcessingError) -> Option<SubIndication> {
    match error {
        ReferenceProcessingError::Policy(violation) => policy(violation),
        ReferenceProcessingError::Provider(error) => provider(error),
        ReferenceProcessingError::MissingUri => Some(SignedDataNotFound),
        // §5.2.7.4 step 1: the signed data cannot be obtained.
        ReferenceProcessingError::UriDereference(error)
        | ReferenceProcessingError::Transform(error) => transform(error, SignedDataNotFound),
        _ => None,
    }
}

/// A transform's failure, `otherwise` where nothing more is known.
fn transform(error: &TransformError, otherwise: SubIndication) -> Option<SubIndication> {
    match error {
        TransformError::Policy(violation) => policy(violation),
        // The caller's own transform stopped, for a reason of its own, its
        // implementation broke the contract of such a step, or it cannot run
        // on this element or this representation of the document.
        TransformError::Caller(_)
        | TransformError::CallerShape { .. }
        | TransformError::CallerUnavailable { .. }
        | TransformError::CallerNodeSetUnavailable { .. } => None,
        TransformError::UnsupportedTransform(_)
        | TransformError::AccountedUnsupportedTransform(_)
        | TransformError::C14n(C14nError::UnsupportedAlgorithm(_)) => Some(UNSUPPORTED),
        _ => Some(otherwise),
    }
}

fn canonical(error: &C14nError) -> SubIndication {
    match error {
        C14nError::UnsupportedAlgorithm(_) => UNSUPPORTED,
        _ => FormatFailure,
    }
}

#[cfg(test)]
mod tests;
