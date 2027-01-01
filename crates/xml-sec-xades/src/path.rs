//! The certificate paths xml-sec validated, re-checked by the shared processor.

use crate::Error;
use core::convert::Infallible;
use structured_asn1::Parser;
use structured_asn1::memory::{HashWork, Memory, MemoryError, OwnedVec, Work};
use structured_ltv::pki::{CheckedPath, PathOutcome};
use structured_pkix::path::{
    Anchor, Bounds, BuildError, Context as PathContext, EffectiveKey, Interval, Policy, Truncation,
    ValidationContext, Verified, Verify as PathVerify,
};
use structured_pkix::signature::SignatureValue;
use structured_pkix::temporal::Instant;
use structured_pkix::{AlgorithmIdentifier, Certificate};
use xml_sec::document::NodeIdentity;
use xml_sec::error::account_refusal;
use xml_sec::policy::TrustAnchorSigner;
use xml_sec::provider::KeyAssociation;
use xml_sec::xmldsig::extension::{self, NodeView};
use xml_sec::xmldsig::verify::CatalogueError;
use xml_sec::xmldsig::{
    KeyTrustEvidence, SignatureEvidence, VerifiedSession, VerifyResult, X509ChainError,
    X509TrustEvidence,
};

#[cfg(test)]
mod tests;

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Why a signer has no certificate path for baseline validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathFailure {
    /// Verification established no X.509 path for this signer (for example a
    /// caller-trusted key or cryptographic-only verification).
    NotValidated,
    /// A certificate of the validated path is neither in this Signature's
    /// `KeyInfo` nor in the caller's certificate pool.
    MissingCertificate,
    /// The shared path processor rejected the validated path.
    Rejected,
    /// The shared path processor stopped at an explicit bound.
    Incomplete(Truncation),
}

/// Why a countersignature's checked path could not be supplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterPathError {
    /// The countersigner has no checked path.
    Missing(PathFailure),
    /// The current execution refused the lookup.
    Resource(MemoryError),
}

/// Refuse an identity that is not a Signature of the verified request.
pub(crate) fn require_member<W: Work, Q: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    work: &Q,
) -> Result<(), Error> {
    for entry in session.evidence().signatures() {
        work.charge_work(signature.hash_work()?)?;
        if entry.identity() == signature {
            return Ok(());
        }
    }
    Err(Error::UnknownSignature)
}

/// The verified outcome of one signature; `None` when it was refused before
/// its value was checked.
///
/// # Errors
/// An account spent while it was verified: that says nothing about the
/// signature, so it is no refusal of it.
pub(crate) fn outcome(entry: &SignatureEvidence) -> Result<Option<&VerifyResult>, Error> {
    match entry.result() {
        Ok(result) => Ok(Some(result)),
        Err(error) => account_refusal(error).map_or(Ok(None), |cause| Err(cause.into())),
    }
}

/// The path [`decide`](crate::decide) accepted for one signature, for a level
/// validation whose session verified the signature without judging any path.
#[derive(Debug, Clone, Copy)]
pub struct DecidedPath<'a> {
    /// The signature.
    pub signature: NodeIdentity,
    /// Its DER certificates, the signer first and the trust anchor last, as
    /// [`ChainDecision::certificates`](crate::ChainDecision::certificates)
    /// returns them.
    pub certificates: &'a [&'a [u8]],
    /// The instant the path was accepted at, as
    /// [`ChainDecision::checked_at`](crate::ChainDecision::checked_at) returns it.
    pub checked_at: Instant,
    /// The instant the signature is validated at, the
    /// [`Conditions::now`](crate::Conditions::now) of the decision. It is
    /// later than `checked_at` once a member of the path expired.
    pub validated_at: Instant,
}

/// What names the path of one signer.
#[derive(Clone, Copy)]
pub(crate) enum SignerTrust<'e> {
    /// Verification validated it.
    Verified(&'e X509TrustEvidence),
    /// The caller brings it from a decision; it proves nothing until checked.
    Decided(DecidedPath<'e>),
}

impl SignerTrust<'_> {
    fn checked_at(&self) -> Instant {
        match self {
            Self::Verified(evidence) => evidence.verification_time(),
            Self::Decided(path) => path.checked_at,
        }
    }

    fn validated_at(&self) -> Instant {
        match self {
            Self::Verified(evidence) => evidence.verification_time(),
            Self::Decided(path) => path.validated_at,
        }
    }
}

/// The root and each incorporated countersignature whose path verification
/// validated. Other signatures of the document, including ones nested inside
/// signed content, are not actors of this root.
pub(crate) fn signers<'e, W: Work, Q: Work>(
    session: &'e VerifiedSession<'_, '_, '_, W>,
    root: NodeIdentity,
    counters: &[NodeIdentity],
    work: &Q,
) -> Result<OwnedVec<(NodeIdentity, SignerTrust<'e>)>, Error> {
    signers_on(session, root, counters, &[], work)
}

/// [`signers`], with those whose path `decided` brings.
pub(crate) fn signers_on<'e, W: Work, Q: Work>(
    session: &'e VerifiedSession<'_, '_, '_, W>,
    root: NodeIdentity,
    counters: &[NodeIdentity],
    decided: &[DecidedPath<'e>],
    work: &Q,
) -> Result<OwnedVec<(NodeIdentity, SignerTrust<'e>)>, Error> {
    let mut signers = work.vector();
    for entry in session.evidence().signatures() {
        let identity = entry.identity();
        work.charge_work(
            identity
                .hash_work()?
                .checked_mul(
                    u64::try_from(counters.len() + 1).map_err(|_| MemoryError::WorkExceeded)?,
                )
                .ok_or(MemoryError::WorkExceeded)?,
        )?;
        if identity != root && !counters.contains(&identity) {
            continue;
        }
        if let Some(result) = outcome(entry)?
            && let KeyTrustEvidence::ValidatedX509(evidence) = &result.key_trust
        {
            signers.try_push((identity, SignerTrust::Verified(evidence)))?;
            continue;
        }
        for path in decided {
            work.charge_work(identity.hash_work()?)?;
            if path.signature == identity {
                signers.try_push((identity, SignerTrust::Decided(*path)))?;
                break;
            }
        }
    }
    Ok(signers.into_owned())
}

/// Decode the `X509Certificate` values in the direct `KeyInfo` of each of
/// `signatures`, with the elements that carry them.
pub(crate) fn key_info_certificates<W: Work, Q: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signatures: impl IntoIterator<Item = NodeIdentity>,
    storage: &Q,
) -> Result<OwnedVec<(NodeIdentity, OwnedVec<u8>)>, Error> {
    let mut decoded = storage.vector();
    for signature in signatures {
        let certificates = "X509Certificate";
        each_x509_data_value(session, signature, certificates, storage, |value, bytes| {
            Ok(decoded.try_push((value, bytes?))?)
        })?;
    }
    Ok(decoded.into_owned())
}

/// Give `receive` every element named `local` in the `X509Data` of the
/// `KeyInfo` of `signature`, `X509Certificate` or `X509CRL` (`XMLDSig` 1.1
/// §4.5.4), with its decoded bytes, or why they could not be decoded.
pub(crate) fn each_x509_data_value<W: Work, Q: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    local: &str,
    storage: &Q,
    mut receive: impl FnMut(NodeIdentity, Result<OwnedVec<u8>, Error>) -> Result<(), Error>,
) -> Result<(), Error> {
    // Navigation and base64 decoding are XML queries on the request's own
    // execution; only the retained certificate bytes belong to `storage`.
    let (view, work) = (session.view(), session.execution());
    for key_info in &children(session, signature, "KeyInfo", work)? {
        for data in &children(session, *key_info, "X509Data", work)? {
            for value in &children(session, *data, local, work)? {
                let bytes = extension::with_base64(view, *value, work, |bytes| {
                    let mut copy = storage.vector();
                    copy.try_extend_from_slice(bytes)
                        .map(|()| copy.into_owned())
                });
                let bytes = match bytes {
                    Ok(copied) => copied.map_err(Error::from),
                    Err(error) => Err(error.into()),
                };
                receive(*value, bytes)?;
            }
        }
    }
    Ok(())
}

/// The instant `signature` is validated at, if it has a path.
pub(crate) fn verification_time(
    signers: &[(NodeIdentity, SignerTrust<'_>)],
    signature: NodeIdentity,
) -> Option<Instant> {
    signers
        .iter()
        .find(|(identity, _)| *identity == signature)
        .map(|(_, trust)| trust.validated_at())
}

/// The instant the path of `signature` is checked at, if it has one.
pub(crate) fn check_time(
    signers: &[(NodeIdentity, SignerTrust<'_>)],
    signature: NodeIdentity,
) -> Option<Instant> {
    signers
        .iter()
        .find(|(identity, _)| *identity == signature)
        .map(|(_, trust)| trust.checked_at())
}

/// The decoded `KeyInfo` certificates followed by each of the caller's lists.
pub(crate) fn candidates<'c, Q: Work>(
    decoded: &'c [(NodeIdentity, OwnedVec<u8>)],
    [first, second]: [&[&'c [u8]]; 2],
    work: &Q,
) -> Result<OwnedVec<&'c [u8], Q>, Error> {
    let mut candidates = work.vector();
    candidates.try_reserve_exact(decoded.len() + first.len() + second.len())?;
    for (_, bytes) in decoded {
        candidates.try_push(&bytes[..])?;
    }
    candidates.try_extend_from_slice(first)?;
    candidates.try_extend_from_slice(second)?;
    Ok(candidates)
}

fn children<W: Work, Q: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    parent: NodeIdentity,
    local: &str,
    work: &Q,
) -> Result<OwnedVec<NodeIdentity>, Error> {
    let view = session.view();
    let mut found = work.vector();
    let mut next = extension::first_child(view, parent, work)?;
    while let Some(node) = next {
        let matches = extension::inspect_node(view, node, work, |value| {
            matches!(
                value,
                NodeView::Element { namespace: Some(namespace), local_name }
                    if namespace == DS && local_name == local
            )
        })?;
        if matches {
            found.try_push(node)?;
        }
        next = extension::next_sibling(view, parent, node, work)?;
    }
    Ok(found.into_owned())
}

/// One signer, what names its path and the path as positions into the parsed
/// certificates, leaf to anchor.
type SignerPath<'d> = (
    NodeIdentity,
    SignerTrust<'d>,
    Result<OwnedVec<usize>, PathFailure>,
);

/// The parsed certificates of every signer's validated path.
pub(crate) struct Selection<'d> {
    certificates: OwnedVec<Certificate<'d>>,
    signers: OwnedVec<SignerPath<'d>>,
}

/// Identify the exact certificates of each validated path among `candidates`
/// by their recorded path identities, and parse each certificate once with
/// the operation's policy-bounded certificate parser. A decided path is taken
/// only when it ends at one of `anchors`.
pub(crate) fn select<'d, Q: Work>(
    signers: &[(NodeIdentity, SignerTrust<'d>)],
    candidates: &[&'d [u8]],
    anchors: &[&[u8]],
    parser: &'d Parser,
    work: &Q,
) -> Result<Selection<'d>, Error> {
    let mut identities: OwnedVec<Option<[u8; 32]>, Q> = work.vector();
    identities.try_reserve_exact(candidates.len())?;
    for _ in candidates {
        identities.try_push(None)?;
    }
    // Candidate index of each parsed certificate, parallel to `certificates`.
    let mut sources: OwnedVec<usize, Q> = work.vector();
    let mut certificates = work.vector();
    let mut selected = work.vector();
    for (signature, trust) in signers {
        let evidence = match trust {
            SignerTrust::Verified(evidence) => evidence,
            SignerTrust::Decided(decided) => {
                let path = parse_decided(decided, anchors, parser, &mut certificates, work)?;
                // `sources` stays parallel to `certificates`; no candidate
                // has this position.
                while sources.len() < certificates.len() {
                    sources.try_push(usize::MAX)?;
                }
                selected.try_push((*signature, *trust, path))?;
                continue;
            }
        };
        let mut path = work.vector();
        let mut missing = false;
        for fingerprint in evidence.certificate_fingerprints() {
            let Some(index) = find(candidates, &mut identities, fingerprint, work)? else {
                missing = true;
                break;
            };
            work.charge_work(u64::try_from(sources.len()).map_err(|_| MemoryError::WorkExceeded)?)?;
            let position =
                if let Some(position) = sources.iter().position(|source| *source == index) {
                    position
                } else {
                    let certificate = Certificate::read(parser, candidates[index], 0)
                        .map_err(X509ChainError::Processing)?;
                    sources.try_push(index)?;
                    certificates.try_push(certificate)?;
                    certificates.len() - 1
                };
            path.try_push(position)?;
        }
        selected.try_push((
            *signature,
            *trust,
            if missing {
                Err(PathFailure::MissingCertificate)
            } else {
                Ok(path.into_owned())
            },
        ))?;
    }
    Ok(Selection {
        certificates: certificates.into_owned(),
        signers: selected.into_owned(),
    })
}

/// Parse the certificates of `decided` after those of other signers.
fn parse_decided<'d, Q: Work>(
    decided: &DecidedPath<'d>,
    anchors: &[&[u8]],
    parser: &'d Parser,
    certificates: &mut OwnedVec<Certificate<'d>, Q>,
    work: &Q,
) -> Result<Result<OwnedVec<usize>, PathFailure>, Error> {
    let Some(last) = decided.certificates.last() else {
        return Ok(Err(PathFailure::NotValidated));
    };
    let mut anchored = false;
    for anchor in anchors {
        work.charge_work(u64::try_from(last.len()).map_err(|_| MemoryError::WorkExceeded)?)?;
        anchored |= anchor == last;
    }
    if !anchored {
        return Ok(Err(PathFailure::NotValidated));
    }
    let mut path = work.vector();
    for bytes in decided.certificates {
        let certificate =
            Certificate::read(parser, bytes, 0).map_err(X509ChainError::Processing)?;
        path.try_push(certificates.len())?;
        certificates.try_push(certificate)?;
    }
    Ok(Ok(path.into_owned()))
}

fn find<Q: Work>(
    candidates: &[&[u8]],
    identities: &mut [Option<[u8; 32]>],
    fingerprint: &[u8; 32],
    work: &Q,
) -> Result<Option<usize>, Error> {
    for (index, candidate) in candidates.iter().enumerate() {
        let identity = if let Some(identity) = identities[index] {
            identity
        } else {
            // The same internal identity the trust evidence recorded,
            // independent of the document's digest policy.
            let identity = X509TrustEvidence::certificate_identity_in(candidate, work)?;
            identities[index] = Some(identity);
            identity
        };
        work.charge_work(32)?;
        if identity == *fingerprint {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

/// Checked paths keyed by their signer.
pub(crate) struct Paths<'d> {
    entries: OwnedVec<(NodeIdentity, Result<CheckedPath<'d>, PathFailure>)>,
}

impl<'d> Paths<'d> {
    /// The checked path of `signature`, or why it has none. Every identity
    /// comparison is charged to `work` first.
    pub(crate) fn get<Q: Work>(
        &self,
        signature: NodeIdentity,
        work: &Q,
    ) -> Result<&CheckedPath<'d>, CounterPathError> {
        for (signer, path) in &self.entries {
            work.charge_work(
                signature
                    .hash_work()
                    .and_then(|cost| cost.checked_mul(2).ok_or(MemoryError::WorkExceeded))
                    .map_err(CounterPathError::Resource)?,
            )
            .map_err(CounterPathError::Resource)?;
            if *signer == signature {
                return path
                    .as_ref()
                    .map_err(|failure| CounterPathError::Missing(*failure));
            }
        }
        Err(CounterPathError::Missing(PathFailure::NotValidated))
    }
}

/// Re-check each selected path with the operation's provider, certificate
/// policy and path bounds.
pub(crate) fn check<'d, W: Work, Q: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    selection: &'d Selection<'d>,
    (root, span): (NodeIdentity, Option<Interval>),
    work: &Q,
) -> Result<Paths<'d>, Error> {
    let mut entries = work.vector();
    for (signature, trust, path) in &selection.signers {
        let interval = span
            .filter(|_| *signature == root)
            .unwrap_or_else(|| Interval::at_instant(trust.checked_at()));
        let mut outcome = match path {
            Ok(path) => checked(session, &selection.certificates, interval, path, work)?,
            Err(failure) => Err(*failure),
        };
        // Verification's own path is the one its key came from; a path the
        // caller brings must end at the key that verified this signature.
        if let (SignerTrust::Decided(_), Ok(path)) = (trust, &outcome) {
            let same = session.with_key_association_in(
                *signature,
                path.target().key(),
                work,
                |association| Ok::<_, Infallible>(association == KeyAssociation::Same),
            );
            match same {
                Ok(true) => {}
                Ok(false) => outcome = Err(PathFailure::NotValidated),
                Err(CatalogueError::Processing(error)) => return Err(error.into()),
                Err(CatalogueError::Visitor(never)) => match never {},
            }
        }
        entries.try_push((*signature, outcome))?;
    }
    Ok(Paths {
        entries: entries.into_owned(),
    })
}

fn checked<'d, W: Work, Q: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    certificates: &'d [Certificate<'d>],
    interval: Interval,
    path: &[usize],
    work: &Q,
) -> Result<Result<CheckedPath<'d>, PathFailure>, Error> {
    let Some((anchor, members)) = path.split_last() else {
        return Ok(Err(PathFailure::MissingCertificate));
    };
    if members.is_empty() {
        return direct(session, &certificates[*anchor], interval, work);
    }
    let mut chain = work.vector();
    for position in members {
        chain.try_push(&certificates[*position])?;
    }
    check_chain(session, &chain, &certificates[*anchor], interval, work)
}

/// The signer verification took as a trust anchor itself, bound to that exact
/// certificate (EN 319 102-1 V1.4.1 §5.2.6.4 step 1). Under
/// `TrustAnchorSigner::Accepted` the anchor is trusted throughout, its validity
/// included (step 1(b)); otherwise it is held to its validity over `interval`
/// as any path certificate is (RFC 5280 §6.1.3(a)(2)).
fn direct<'d, W: Work, Q: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    anchor: &'d Certificate<'d>,
    interval: Interval,
    work: &Q,
) -> Result<Result<CheckedPath<'d>, PathFailure>, Error> {
    let validity = anchor.tbs().validity();
    if session.trust_anchor_signer() == TrustAnchorSigner::Validated
        && !(validity.not_before().instant() <= interval.from_instant()
            && interval.to_instant() <= validity.not_after().instant())
    {
        return Ok(Err(PathFailure::Rejected));
    }
    let checked = structured_ltv::pki::check_direct_anchor(
        anchor,
        Anchor::from_certificate(anchor),
        interval,
        work,
    )
    .map_err(X509ChainError::Processing)?;
    // The target is the anchor's own certificate, so the bytes always agree.
    Ok(checked.ok_or(PathFailure::Rejected))
}

/// One leaf-first chain through the shared processor over `interval`, with the
/// operation's provider, certificate policy and path bounds.
pub(crate) fn check_chain<'d, W: Work, Q: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    chain: &[&'d Certificate<'d>],
    anchor: &'d Certificate<'d>,
    interval: Interval,
    work: &Q,
) -> Result<Result<CheckedPath<'d>, PathFailure>, Error> {
    let verifier = session.certificate_path_verifier(chain, anchor);
    let context = ValidationContext {
        execution: work,
        interval,
        policy: Policy::default(),
        bounds: session.certificate_path_bounds(),
        verifier: &verifier,
        watch: &(),
        recognizer: &(),
    };
    match structured_ltv::pki::check_path_with_validity(
        chain,
        Anchor::from_certificate(anchor),
        &context,
        session.certificate_path_validity(),
    ) {
        Ok(PathOutcome::Accepted(path)) => Ok(Ok(path)),
        Ok(PathOutcome::Rejected(_)) => Ok(Err(PathFailure::Rejected)),
        Ok(PathOutcome::Incomplete(reason)) => Ok(Err(PathFailure::Incomplete(reason))),
        Err(BuildError::Processing(error)) => Err(X509ChainError::Processing(error).into()),
        Err(BuildError::Verification(error)) => Err(error.into()),
        Err(BuildError::Recognition(never)) => match never {},
    }
}

/// Discovery answers which issuers name each other; it proves nothing.
/// [`check_chain`] authenticates every edge of a candidate once, so a forged
/// issuer can only cost its own path's rejection.
struct Unverified;

impl PathVerify for Unverified {
    type Error = core::convert::Infallible;

    fn verify(
        &self,
        _algorithm: &AlgorithmIdentifier<'_>,
        _key: EffectiveKey<'_>,
        _signed: &[u8],
        _signature: SignatureValue<'_>,
        _execution: &Memory,
    ) -> Result<Verified, Self::Error> {
        Ok(Verified::Yes)
    }
}

/// The caller's trust anchors, the certificates every issuer may come from
/// and the account path work spends.
pub(crate) struct Authorities<'d> {
    pub(crate) anchors: &'d [Certificate<'d>],
    /// `anchors` in the form path building takes, built once per validation.
    pub(crate) anchored: &'d [Anchor<'d>],
    pub(crate) pool: &'d [&'d Certificate<'d>],
    pub(crate) responders: &'d [crate::level::ConfiguredResponder<'d>],
    pub(crate) memory: &'d Memory,
}

/// The first candidate path from `target` to a caller anchor that the shared
/// processor accepts over `interval`.
pub(crate) fn discover<'d, W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    authorities: &Authorities<'d>,
    target: &'d Certificate<'d>,
    interval: Interval,
) -> Result<Result<CheckedPath<'d>, PathFailure>, Error> {
    let memory = authorities.memory;
    let bounds = session.certificate_path_bounds();
    let context = PathContext {
        execution: memory,
        anchors: authorities.anchored,
        interval,
        bounds: Bounds {
            depth: bounds.depth,
            work: bounds.work,
            policies: bounds.policies,
            ..Bounds::default()
        },
        policy: Policy::default(),
        verifier: &Unverified,
        watch: &(),
        recognizer: &(),
    };
    let found = match structured_pkix::path::build_with_validity(
        target,
        authorities.pool,
        &context,
        session.certificate_path_validity(),
    ) {
        Ok(found) => found,
        Err(BuildError::Processing(error)) => return Err(X509ChainError::Processing(error).into()),
        Err(BuildError::Verification(never) | BuildError::Recognition(never)) => match never {},
    };
    let mut failure = found
        .truncated()
        .map_or(PathFailure::NotValidated, PathFailure::Incomplete);
    for candidate in found.paths() {
        let Some(anchor) = candidate.anchor().certificate() else {
            continue;
        };
        match check_chain(session, candidate.certificates(), anchor, interval, memory)? {
            Ok(path) => return Ok(Ok(path)),
            Err(reason) => failure = reason,
        }
    }
    Ok(Err(failure))
}
