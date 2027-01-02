//! The facts of one decision, copied onto the account of the operation.

use structured_asn1::memory::{Memory, MemoryError, OwnedText, OwnedVec, Work};
use xml_sec::document::NodeIdentity;
use xml_sec::xmldsig::{DsigError, VerifiedSession};
use xml_sec_xades::{
    ChainDecision, SignatureDecision, Syntax, TimestampRole, TokenDecision, TokenIntegrity,
    refusal_finding,
};

use super::validate::incomplete;
use crate::format::SignatureParts;
use crate::temporal::Instant;
use crate::{
    Baseline, Chain, Covered, Decision, Diagnostic, Error, Stamped, Timestamp, TimestampState,
};

/// The path among the chains of one signature its level is judged on: the one
/// it was decided on, or the first accepted where that one is not.
#[derive(Clone, Copy)]
pub(crate) struct Accepted {
    pub(crate) signature: NodeIdentity,
    pub(crate) chain: usize,
    pub(crate) checked_at: Instant,
}

/// One signature on the way to its report.
pub(crate) struct Judged {
    pub(crate) signature: NodeIdentity,
    pub(crate) parts: SignatureParts,
    pub(crate) accepted: Option<Accepted>,
}

/// The report of a signature whose processing `error` stopped before its value
/// was checked.
pub(crate) fn refused<W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    error: &DsigError,
) -> Result<Option<Judged>, Error> {
    let Some(finding) = refusal_finding(error) else {
        return Ok(None);
    };
    let memory = session.execution().memory();
    let mut diagnostics = memory.vector();
    diagnostics.try_push(Diagnostic::Refused(Diagnostic::text(error, memory)?))?;
    Ok(Some(Judged {
        signature,
        accepted: None,
        parts: SignatureParts {
            id: id(session, signature)?,
            countersigns: None,
            covered: memory.vector(),
            decision: Decision::Finding(finding),
            stage: None,
            axes: None,
            baseline: Baseline::Undetermined,
            timestamps: memory.vector(),
            signer: None,
            signer_status: None,
            chains: memory.vector(),
            proven_at: None,
            claimed_at: None,
            diagnostics,
        },
    }))
}

/// The report of a signature that was decided, but for its baseline level.
pub(crate) fn decided(
    signature: NodeIdentity,
    id: Option<OwnedText>,
    covered: OwnedVec<Covered>,
    found: &SignatureDecision<'_>,
    memory: &Memory,
) -> Result<Judged, MemoryError> {
    // Another valid path may lack what a level asks of the path decided on.
    let decided_on = found.current().and_then(|outcome| outcome.path);
    let mut accepted: Option<Accepted> = None;
    let mut chains = memory.vector();
    for (position, chain) in found.chains().iter().enumerate() {
        if let (None, Some(checked_at)) = (chain.rejection(), chain.checked_at())
            && (accepted.is_none() || decided_on == Some(position))
        {
            accepted = Some(Accepted {
                signature,
                chain: position,
                checked_at,
            });
        }
        chains.try_push(copy_chain(chain, memory)?)?;
    }
    let mut timestamps = memory.vector();
    for token in found.tokens() {
        timestamps.try_push(timestamp(token))?;
    }
    // After the tokens, whose positions the diagnostics name.
    let unread = found.unread_timestamps().iter();
    let unread = unread.map(|role| (stamped(*role), TimestampState::Broken));
    let unsupported = found.unsupported_timestamps().iter();
    let unsupported = unsupported.map(|_| (Stamped::References, TimestampState::Unsupported));
    for (stamped, state) in unread.chain(unsupported) {
        timestamps.try_push(Timestamp {
            stamped,
            state,
            made: None,
            current: None,
            past: None,
        })?;
    }
    Ok(Judged {
        signature,
        accepted,
        parts: SignatureParts {
            id,
            countersigns: found.countersigns(),
            covered,
            decision: found.decision(),
            stage: found.stage(),
            axes: found.current().map(|outcome| outcome.axes),
            // EN 319 132-1 V1.3.1 §6 states its levels for its own properties.
            baseline: match found.syntax() {
                None | Some(Syntax::En319132) => Baseline::Undetermined,
                Some(_) => Baseline::NotApplicable,
            },
            timestamps,
            signer: match found.signer() {
                Some(signer) => Some(copy(signer, memory)?),
                None => None,
            },
            signer_status: found.signer_status(),
            chains,
            proven_at: found.best_signature_time(),
            claimed_at: found.claimed_time(),
            diagnostics: diagnostics(found, memory)?,
        },
    })
}

/// The identifier of `signature` in the document.
pub(crate) fn id<W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
) -> Result<Option<OwnedText>, Error> {
    let node = session
        .view()
        .node_of_identity(signature)
        .map_err(|error| incomplete(error.into()))?;
    let id = node
        .attribute("Id")
        .map(|id| OwnedText::try_from_str(id, session.execution().memory()));
    Ok(id.transpose()?)
}

fn copy(bytes: &[u8], memory: &Memory) -> Result<OwnedVec<u8>, MemoryError> {
    let mut copied = memory.vector();
    copied.try_extend_from_slice(bytes)?;
    Ok(copied)
}

fn copy_chain(chain: &ChainDecision<'_>, memory: &Memory) -> Result<Chain, MemoryError> {
    let mut certificates = memory.vector();
    for certificate in chain.certificates() {
        certificates.try_push(copy(certificate, memory)?)?;
    }
    let mut authorities = memory.vector();
    authorities.try_extend_from_slice(chain.authorities())?;
    Ok(Chain {
        anchor: chain.anchor(),
        accepted: chain.rejection().is_none(),
        certificates,
        authorities,
    })
}

fn timestamp(token: &TokenDecision) -> Timestamp {
    let state = match token.integrity() {
        TokenIntegrity::Intact => TimestampState::Intact,
        TokenIntegrity::MissingSigner => TimestampState::MissingSigner,
        TokenIntegrity::ImprintMismatch
        | TokenIntegrity::SignatureInvalid
        | TokenIntegrity::ContentMismatch
        | TokenIntegrity::Rejected => TimestampState::Broken,
    };
    Timestamp {
        stamped: stamped(token.role()),
        state,
        made: token
            .generated()
            .filter(|_| state == TimestampState::Intact)
            .map(|made| (made.earliest, made.latest)),
        current: token.current(),
        past: token.decision(),
    }
}

fn stamped(role: TimestampRole) -> Stamped {
    match role {
        TimestampRole::Signature => Stamped::Signature,
        TimestampRole::AllDataObjects | TimestampRole::IndividualDataObjects => Stamped::Content,
        TimestampRole::SignatureAndReferences | TimestampRole::ReferencesOnly => {
            Stamped::References
        }
        TimestampRole::Archive => Stamped::Archive,
    }
}

fn diagnostics(
    found: &SignatureDecision<'_>,
    memory: &Memory,
) -> Result<OwnedVec<Diagnostic>, MemoryError> {
    let mut diagnostics = memory.vector();
    for part in found.unread_parts() {
        let cause = part.cause();
        let text = match part.token() {
            Some(token) => Diagnostic::text(format_args!("token {token}: {cause}"), memory)?,
            None => Diagnostic::text(cause, memory)?,
        };
        diagnostics.try_push(Diagnostic::PropertiesUnread(text))?;
    }
    for fault in found.token_faults() {
        diagnostics.try_push(Diagnostic::TimestampRejected {
            timestamp: fault.token(),
            reason: Diagnostic::text(format_args!("{:?}", fault.cause()), memory)?,
        })?;
    }
    if found.is_truncated() {
        diagnostics.try_push(Diagnostic::PathSearchTruncated)?;
    }
    Ok(diagnostics)
}
