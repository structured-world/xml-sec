//! Every prospective chain of one signer and what the available status
//! evidence says about its members (EN 319 102-1 V1.4.1 §5.2.6.4).

use super::material::{IssuedMaterial, issued_material, readable};
use crate::Error;
use crate::fault::is_status_unusable;
use crate::level::ConfiguredResponder;
use crate::path::{self, PathFailure};
use crate::status::StatusError;
use structured_asn1::memory::{Memory, MemoryError, OwnedVec, Work};
use structured_ltv::pki::status::{
    self as revocation, ExpiryEvidence, Finding, Query, Responder, Source, Statement, Status,
};
use structured_ltv::pki::{CheckedPath, CrlAuthority};
use structured_ltv::validation::long_term::{Validity, ValidityModel};
use structured_ltv::validation::{Chain, Material, RevocationIssuer, RevocationRetry};
use structured_pkix::crl::{CertificateList, Reason};
use structured_pkix::ocsp::{AuthoritySource, BasicResponse};
use structured_pkix::path::{
    Anchor, Bounds, EffectiveKey, Interval, Policy, ValidationContext, prospective,
};
use structured_pkix::temporal::{Instant, LeapTable};
use structured_pkix::{Certificate, Time};
use xml_sec::policy::{CertificateSignatureAlgorithms, PolicyViolation, TrustAnchorSigner};
use xml_sec::provider::ProviderError;
use xml_sec::xmldsig::cms::CmsProviderError;
use xml_sec::xmldsig::{VerifiedSession, X509ChainError};

/// Everything a chain and its statuses may be built from.
pub(super) struct Evidence<'d> {
    /// Certificates that may issue one another; none of them is trusted.
    pub(super) pool: &'d [&'d Certificate<'d>],
    pub(super) anchors: &'d [Certificate<'d>],
    /// `anchors` in the form the path search takes.
    pub(super) offered: &'d [Anchor<'d>],
    pub(super) lists: &'d [&'d CertificateList<'d>],
    pub(super) responses: &'d [&'d BasicResponse<'d>],
    /// Which of `lists` and which of `responses` the caller supplied.
    pub(super) supplied: (&'d [bool], &'d [bool]),
    pub(super) responders: &'d [ConfiguredResponder<'d>],
    /// The certificates of `responders`, at the same positions.
    pub(super) configured: &'d [Certificate<'d>],
    pub(super) utc: &'d LeapTable<'d>,
    pub(super) max_freshness_seconds: Option<u64>,
    /// The methods the signatures of certificates, CRLs, OCSP responses and
    /// tokens are judged by, where they are listed.
    pub(super) admitted_methods: Option<&'d CertificateSignatureAlgorithms>,
    pub(super) now: Instant,
    pub(super) memory: &'d Memory,
}

impl Evidence<'_> {
    /// What the signature `issuer` made on `certificate` rests on.
    fn certified(
        &self,
        certificate: &Certificate<'_>,
        issuer: &Certificate<'_>,
    ) -> Result<IssuedMaterial, Error> {
        let method = certificate.signature_algorithm();
        issued_material(method, issuer, self.admitted_methods, self.memory)
    }
}

/// Why a prospective chain was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainRejection {
    /// Its members are at no instant all valid, as the shell model requires.
    NeverValidTogether,
    /// Path validation did not accept it.
    Path(PathFailure),
    /// It holds while its members are valid, and a CA member is outside its
    /// validity at the validation time (§5.2.6.4 step 4, RFC 5280
    /// §6.1.3(a)(2)).
    AuthorityOutsideValidity,
}

/// One authenticated source of a status.
#[derive(Clone, Copy)]
pub(super) struct SignedSource<'d> {
    /// Position among the lists, then the responses.
    pub(super) position: usize,
    pub(super) signer: &'d Certificate<'d>,
    /// What its signature rests on.
    pub(super) material: IssuedMaterial,
    /// The path of a `signer` that is not on the chain the status is about.
    pub(super) delegation: Option<Delegation>,
}

/// What a path of its own says of a CRL signer or responder that is neither a
/// member of the chain nor its anchor.
#[derive(Clone, Copy)]
pub(super) struct Delegation {
    /// The last instant that path is valid at.
    pub(super) until: Instant,
    /// What the signature on the signer's certificate rests on. Its issuer is
    /// on the chain, which has the rest.
    pub(super) material: IssuedMaterial,
}

/// The chain a status is read for, and who may state one.
struct Authorities<'p, 'd> {
    path: &'p CheckedPath<'d>,
    /// As [`authority_paths`] found them.
    others: &'p [CheckedPath<'d>],
    model: ValidityModel,
}

impl<'d> Authorities<'_, 'd> {
    /// The path of its own that `signer` has.
    fn delegation(
        &self,
        signer: &Certificate<'_>,
        evidence: &Evidence<'d>,
    ) -> Result<Option<Delegation>, Error> {
        let is_signer = |other: &Certificate<'_>| other.as_bytes() == signer.as_bytes();
        let anchor = self.path.anchor().certificate();
        let mut members = self.path.members().iter();
        if anchor.is_some_and(is_signer) || members.any(|member| is_signer(member.certificate())) {
            return Ok(None);
        }
        // The last member of a path is its target.
        let own = self.others.iter().find_map(|path| {
            let (target, above) = path.members().split_last()?;
            is_signer(target.certificate()).then_some((path, above))
        });
        let Some((path, above)) = own else {
            return Ok(None);
        };
        let issuer = above.last().map_or(path.anchor().certificate(), |issuer| {
            Some(issuer.certificate())
        });
        let members = above.iter().map(|member| member.certificate());
        let Some((valid, issuer)) = chain_validity(self.model, signer, members).zip(issuer) else {
            return Ok(None);
        };
        Ok(Some(Delegation {
            until: valid.not_after,
            material: evidence.certified(signer, issuer)?,
        }))
    }
}

impl<'d> SignedSource<'d> {
    fn new(
        position: usize,
        signer: &'d Certificate<'d>,
        delegation: Option<Delegation>,
        evidence: &Evidence<'d>,
    ) -> Result<Self, Error> {
        let (lists, responses) = (evidence.lists, evidence.responses);
        let method = match position.checked_sub(lists.len()) {
            None => lists[position].signature_algorithm(),
            Some(response) => responses[response].signature_algorithm(),
        };
        Ok(Self {
            position,
            signer,
            material: issued_material(method, signer, evidence.admitted_methods, evidence.memory)?,
            delegation,
        })
    }

    /// What it rests on, the certificate of a delegated signer included.
    fn materials(&self) -> impl Iterator<Item = Material> {
        let delegated = self.delegation.map(|delegation| delegation.material);
        let signed = [self.material].into_iter().chain(delegated);
        signed.flat_map(IssuedMaterial::materials)
    }
}

/// One authenticated clear or revoked statement about a chain member.
#[derive(Clone, Copy)]
pub(super) struct Record<'d> {
    pub(super) source: SignedSource<'d>,
    /// The complete CRL a delta was read with.
    pub(super) base: Option<SignedSource<'d>>,
    pub(super) issued: Instant,
    /// The exclusive end of the statement's freshness (§5.2.5.4).
    pub(super) fresh_before: Option<Instant>,
    pub(super) revoked: Option<(Instant, Option<Reason>)>,
    /// Whether it clears for some of the revocation reasons only (RFC 5280
    /// §6.3.3), so that it does not clear the member by itself.
    pub(super) is_partial: bool,
}

/// One chain member and the statements about it.
pub(super) struct MemberRecords<'d> {
    pub(super) certificate: &'d Certificate<'d>,
    /// What the signature on `certificate` rests on.
    pub(super) material: IssuedMaterial,
    pub(super) records: OwnedVec<Record<'d>>,
}

/// A chain the path processor accepts while all its members are valid,
/// issuer to target, as past certificate validation reads it (§5.6.2.1): one
/// that fails only at the validation time is still a historical candidate.
pub(super) struct History<'d> {
    pub(super) validity: Validity,
    pub(super) members: OwnedVec<MemberRecords<'d>>,
}

/// Which certificates one prospective chain is made of.
pub(super) struct Route<'d> {
    /// Position of its anchor among the supplied ones.
    pub(super) anchor: usize,
    /// DER, signer first and anchor last.
    pub(super) certificates: OwnedVec<&'d [u8]>,
    /// The instant path validation was run at, when it was.
    pub(super) checked_at: Option<Instant>,
}

impl<'d> Route<'d> {
    /// The route from `chain`, signer first, to the anchor at `position`. An
    /// anchor that is itself the signer has no `chain`.
    fn new(
        chain: &[&'d Certificate<'d>],
        position: usize,
        evidence: &Evidence<'d>,
    ) -> Result<Self, MemoryError> {
        let mut certificates = evidence.memory.vector();
        for certificate in chain {
            certificates.try_push(certificate.as_bytes())?;
        }
        certificates.try_push(evidence.anchors[position].as_bytes())?;
        Ok(Self {
            anchor: position,
            certificates: certificates.into_owned(),
            checked_at: None,
        })
    }
}

/// When a stale or suspended status is worth asking again.
#[derive(Clone, Copy)]
pub(super) struct Retry {
    pub(super) when: RevocationRetry,
    /// Position of the source that states the status, as in [`SignedSource`].
    pub(super) source: usize,
    /// Whether the status is the signer's own and not that of an authority.
    pub(super) of_signer: bool,
}

/// One prospective chain.
pub(super) struct ChainFacts<'d> {
    pub(super) chain: Chain,
    pub(super) rejection: Option<ChainRejection>,
    pub(super) route: Route<'d>,
    /// The signer's own status by the sources this chain authorizes.
    pub(super) signer_status: Status,
    /// Support for the signer's non-revocation once it expired.
    pub(super) expiry_evidence: ExpiryEvidence,
    /// The status of each CA member.
    pub(super) statuses: OwnedVec<Status>,
    /// What the members rest on, then what `relied` does.
    pub(super) materials: OwnedVec<Material>,
    /// The sources that say a member is not revoked.
    pub(super) relied: OwnedVec<SignedSource<'d>>,
    pub(super) issuers: OwnedVec<RevocationIssuer>,
    pub(super) retry: Option<Retry>,
    pub(super) history: Option<History<'d>>,
}

impl<'d> ChainFacts<'d> {
    fn without_members(
        chain: Chain,
        rejection: Option<ChainRejection>,
        route: Route<'d>,
        memory: &Memory,
    ) -> Self {
        Self {
            chain,
            rejection,
            route,
            signer_status: Status::NoEvidence,
            expiry_evidence: ExpiryEvidence::Unestablished,
            statuses: memory.vector().into_owned(),
            materials: memory.vector().into_owned(),
            relied: memory.vector().into_owned(),
            issuers: memory.vector().into_owned(),
            retry: None,
            history: None,
        }
    }
}

/// Every prospective chain of one signer, in the order they were found.
pub(super) struct PathFacts<'d> {
    pub(super) chains: OwnedVec<ChainFacts<'d>>,
    /// The signer's validity period.
    pub(super) validity: Validity,
    /// A bound of the policy stopped the search or a chain's check, so the
    /// chains are not all there could be.
    pub(super) truncated: bool,
}

/// The validity period of `certificate`.
pub(super) fn validity(certificate: &Certificate<'_>) -> Validity {
    let period = certificate.tbs().validity();
    Validity {
        not_before: period.not_before().instant(),
        not_after: period.not_after().instant(),
    }
}

/// The time the chain of `first` below `members` is valid under `model`, if
/// there is any. In the shell model every member has to be valid; in the chain
/// model each only when it issued the next, which path validation checks.
fn chain_validity<'c, 'd: 'c>(
    model: ValidityModel,
    first: &Certificate<'_>,
    members: impl IntoIterator<Item = &'c Certificate<'d>>,
) -> Option<Validity> {
    let mut joint = validity(first);
    if model == ValidityModel::Chain {
        return Some(joint);
    }
    for member in members {
        let own = validity(member);
        joint.not_before = joint.not_before.max(own.not_before);
        joint.not_after = joint.not_after.min(own.not_after);
    }
    (joint.not_before <= joint.not_after).then_some(joint)
}

/// Whether `error` says that this chain does not hold, rather than that its
/// check could not be completed: one candidate with a key the policy refuses
/// or a method the provider lacks must not hide another.
pub(crate) fn refuses_chain(error: &X509ChainError) -> bool {
    match error {
        X509ChainError::Provider(ProviderError::Unsupported { .. })
        | X509ChainError::UnsupportedSignature(_)
        | X509ChainError::UnsupportedSignatureAlgorithm { .. }
        | X509ChainError::InvalidSignature(_)
        | X509ChainError::KeyPolicy { .. } => true,
        X509ChainError::Policy(violation) => {
            !matches!(violation, PolicyViolation::ResourceLimitExceeded { .. })
        }
        X509ChainError::Processing(error) => !error.is_resource(),
        _ => false,
    }
}

fn checked<'d, W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    chain: &[&'d Certificate<'d>],
    anchor: &'d Certificate<'d>,
    interval: Interval,
    memory: &Memory,
) -> Result<Result<CheckedPath<'d>, PathFailure>, Error> {
    match path::check_chain(session, chain, anchor, interval, memory) {
        Err(Error::Certificate(error)) if refuses_chain(&error) => Ok(Err(PathFailure::Rejected)),
        outcome => outcome,
    }
}

/// Every chain from `signer` to a supplied anchor, with its members' statuses.
pub(super) fn path_facts<'d, W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signer: &'d Certificate<'d>,
    evidence: &Evidence<'d>,
) -> Result<PathFacts<'d>, StatusError> {
    let memory = evidence.memory;
    let mut facts = PathFacts {
        chains: memory.vector().into_owned(),
        validity: validity(signer),
        truncated: false,
    };
    let mut chains = memory.vector();
    if let Some(anchor) = anchor_position(evidence, signer) {
        // RFC 5280 §6.1.1(d): an anchor is an input, not a path member, so it
        // has no revocation status. A policy that trusts it directly ends
        // the block here (§5.2.6.4 step 1(b)); otherwise this one-member
        // path is one prospective chain and step 2 finds the others.
        let direct = session.trust_anchor_signer() == TrustAnchorSigner::Accepted;
        let chain = if direct {
            Chain::DirectTrust
        } else {
            Chain::Valid
        };
        let mut route = Route::new(&[], anchor, evidence).map_err(Error::from)?;
        route.checked_at = Some(evidence.now);
        chains
            .try_push(ChainFacts {
                signer_status: Status::NotRevoked {
                    basis: 0,
                    later: None,
                },
                ..ChainFacts::without_members(chain, None, route, memory)
            })
            .map_err(Error::from)?;
        if direct {
            facts.chains = chains.into_owned();
            return Ok(facts);
        }
    }
    let bounds = session.certificate_path_bounds();
    let bounds = Bounds {
        depth: bounds.depth,
        work: bounds.work,
        policies: bounds.policies,
        ..Bounds::default()
    };
    let found =
        match prospective::enumerate(signer, evidence.pool, evidence.offered, bounds, memory) {
            Ok(found) => found,
            Err(prospective::Error::Limit(_)) => {
                facts.truncated = true;
                facts.chains = chains.into_owned();
                return Ok(facts);
            }
            Err(prospective::Error::Processing(error)) => return Err(StatusError::Pkix(error)),
            Err(prospective::Error::Verification(never)) => match never {},
        };
    for candidate in &found {
        let Some(anchor) = candidate
            .anchor()
            .certificate()
            .and_then(|anchor| anchor_position(evidence, anchor))
        else {
            continue;
        };
        let chain = candidate.certificates();
        let found = chain_facts(session, signer, chain, anchor, evidence)?;
        if let Some(ChainRejection::Path(PathFailure::Incomplete(_))) = found.rejection {
            facts.truncated = true;
        }
        chains.try_push(found).map_err(Error::from)?;
    }
    facts.chains = chains.into_owned();
    Ok(facts)
}

fn anchor_position(evidence: &Evidence<'_>, certificate: &Certificate<'_>) -> Option<usize> {
    evidence
        .anchors
        .iter()
        .position(|anchor| anchor.as_bytes() == certificate.as_bytes())
}

fn chain_facts<'d, W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signer: &'d Certificate<'d>,
    chain: &[&'d Certificate<'d>],
    position: usize,
    evidence: &Evidence<'d>,
) -> Result<ChainFacts<'d>, StatusError> {
    let (now, memory) = (evidence.now, evidence.memory);
    let anchor = &evidence.anchors[position];
    let mut route = Route::new(chain, position, evidence).map_err(Error::from)?;
    let rejected = |reason, route| {
        ChainFacts::without_members(Chain::GeneralFailure, Some(reason), route, memory)
    };
    // Checked where the chain is valid, as close to `now` as that allows:
    // §5.2.6.4 step 4 leaves the signer's own validity to step 7, the CA
    // members are held to `now` below, and past certificate validation
    // (§5.6.2.1) needs the chain at the times it was valid.
    let model = session.certificate_path_validity().model;
    let Some(valid) = chain_validity(model, signer, chain.iter().copied()) else {
        return Ok(rejected(ChainRejection::NeverValidTogether, route));
    };
    let at = now.max(valid.not_before).min(valid.not_after);
    route.checked_at = Some(at);
    let path = match checked(session, chain, anchor, Interval::at_instant(at), memory)? {
        Ok(path) => path,
        Err(failure) => return Ok(rejected(ChainRejection::Path(failure), route)),
    };
    let authorities_valid = model == ValidityModel::Chain
        || chain.iter().skip(1).all(|member| {
            let own = validity(member);
            own.not_before <= now && now <= own.not_after
        });
    let authorities = authority_paths(session, chain, anchor, evidence)?;
    let count = path.members().len();
    let mut statuses = memory.vector();
    let (mut materials, mut relied) = (memory.vector(), memory.vector());
    let mut issuers = memory.vector();
    let mut members = memory.vector();
    let mut retry = None;
    let (mut own, mut expiry) = (Status::NoEvidence, ExpiryEvidence::Unestablished);
    for member in 0..count {
        let authorities = Authorities {
            path: &path,
            others: &authorities,
            model,
        };
        let assessed = member_status(session, member, &authorities, evidence)?;
        for issuer in &assessed.issuers {
            issuers.try_push(*issuer).map_err(Error::from)?;
        }
        retry = retry.or(assessed.retry);
        if member + 1 == count {
            own = assessed.status;
            expiry = assessed.expiry;
        } else {
            statuses.try_push(assessed.status).map_err(Error::from)?;
        }
        let certificate = path.members()[member].certificate();
        let issuer = member
            .checked_sub(1)
            .map_or(anchor, |issuer| path.members()[issuer].certificate());
        let material = evidence.certified(certificate, issuer)?;
        for material in material.materials() {
            materials.try_push(material).map_err(Error::from)?;
        }
        if let Some(record) = assessed.relied.map(|relied| &assessed.records[relied]) {
            for source in [record.source].into_iter().chain(record.base) {
                relied.try_push(source).map_err(Error::from)?;
            }
        }
        members
            .try_push(MemberRecords {
                certificate,
                material,
                records: assessed.records,
            })
            .map_err(Error::from)?;
    }
    for material in relied.iter().flat_map(SignedSource::materials) {
        materials.try_push(material).map_err(Error::from)?;
    }
    Ok(ChainFacts {
        chain: if authorities_valid {
            Chain::Valid
        } else {
            Chain::GeneralFailure
        },
        rejection: (!authorities_valid).then_some(ChainRejection::AuthorityOutsideValidity),
        route,
        signer_status: own,
        expiry_evidence: expiry,
        statuses: statuses.into_owned(),
        materials: materials.into_owned(),
        relied: relied.into_owned(),
        issuers: issuers.into_owned(),
        retry,
        history: Some(History {
            validity: valid,
            members: members.into_owned(),
        }),
    })
}

/// The paths that may authorize a status source about a member of `chain`:
/// each CA member's part of the chain, and each delegated responder issued by
/// a chain member or the anchor (RFC 6960 §4.2.2.2).
fn authority_paths<'d, W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    chain: &[&'d Certificate<'d>],
    anchor: &'d Certificate<'d>,
    evidence: &Evidence<'d>,
) -> Result<OwnedVec<CheckedPath<'d>>, Error> {
    let memory = evidence.memory;
    let model = session.certificate_path_validity().model;
    // Checked over the whole time the path is valid: §5.2.6.4 step 4 holds
    // the issuance of a status to its issuer's validity, which may be long
    // before the validation time.
    let within = |members: &[&'d Certificate<'d>]| -> Result<Option<CheckedPath<'d>>, Error> {
        let Some((first, others)) = members.split_first() else {
            return Ok(None);
        };
        let Some(valid) = chain_validity(model, first, others.iter().copied()) else {
            return Ok(None);
        };
        let interval = Interval::between_instants(valid.not_before, valid.not_after);
        Ok(checked(session, members, anchor, interval, memory)?.ok())
    };
    let mut found = memory.vector();
    for start in 1..chain.len() {
        if let Some(path) = within(&chain[start..])? {
            found.try_push(path)?;
        }
    }
    if evidence.responses.is_empty() {
        return Ok(found.into_owned());
    }
    // A response may carry its responder's certificate, or the document may
    // incorporate it with the other validation data.
    let mut responders: OwnedVec<&'d Certificate<'d>, _> = memory.vector();
    let carried = evidence
        .responses
        .iter()
        .flat_map(|response| response.certificates());
    for responder in carried.chain(evidence.pool.iter().copied()) {
        let compared = responders.len().checked_add(chain.len());
        let compared = compared.and_then(|count| u64::try_from(count).ok());
        memory.charge_work(compared.ok_or(MemoryError::WorkExceeded)?)?;
        let known = responders
            .iter()
            .chain(chain)
            .any(|other| other.as_bytes() == responder.as_bytes());
        if !known {
            responders.try_push(responder)?;
        }
    }
    let mut delegated = memory.vector();
    for responder in &responders {
        for start in 1..=chain.len() {
            delegated.clear();
            delegated.try_push(*responder)?;
            delegated.try_extend_from_slice(&chain[start..])?;
            if let Some(path) = within(&delegated)? {
                found.try_push(path)?;
                break;
            }
        }
    }
    Ok(found.into_owned())
}

/// The status of one chain member and the evidence behind it.
struct MemberStatus<'d> {
    status: Status,
    /// Support for non-revocation once the member expired (§5.2.6.4 step 7,
    /// NOTE 8).
    expiry: ExpiryEvidence,
    issuers: OwnedVec<RevocationIssuer>,
    records: OwnedVec<Record<'d>>,
    /// Which of `records` says that the member is not revoked, if that is its
    /// status.
    relied: Option<usize>,
    retry: Option<Retry>,
}

fn status_error(
    error: revocation::Error<X509ChainError, CmsProviderError, core::convert::Infallible>,
) -> StatusError {
    use revocation::Error as E;
    match error {
        E::Resource(cause) => Error::Resource(cause).into(),
        E::Processing(cause) => StatusError::Pkix(cause),
        E::Verification(cause) => StatusError::Verification(cause),
        E::Digest(cause) => StatusError::Digest(cause),
        E::DelegateIncomplete(bound) => {
            StatusError::Verification(X509ChainError::PathIncomplete(bound))
        }
        E::CrlBinding(cause) => StatusError::CrlBinding(cause),
        E::OcspBinding(cause) => StatusError::OcspBinding(cause),
        E::Responder(cause) => StatusError::Responder(cause),
        E::Recognition(never) => match never {},
        E::Member | E::Interval => {
            unreachable!("the member is on the path and the interval ends at the assessment time")
        }
    }
}

fn member_status<'d, W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    member: usize,
    authorities: &Authorities<'_, 'd>,
    evidence: &Evidence<'d>,
) -> Result<MemberStatus<'d>, StatusError> {
    let (memory, path) = (evidence.memory, authorities.path);
    let lists = crl_authorities(path, authorities.others, evidence)?;
    let issuer = match member.checked_sub(1) {
        Some(issuer) => Some(path.members()[issuer].certificate()),
        None => path.anchor().certificate(),
    };
    let responders = responders(issuer, authorities.others, evidence)?;
    let mut sources = memory.vector();
    for (list, authorities) in evidence.lists.iter().zip(&lists) {
        sources
            .try_push(Source::Crl { list, authorities })
            .map_err(Error::from)?;
    }
    for response in evidence.responses {
        sources
            .try_push(Source::Ocsp {
                response,
                nonce: None,
                intended_signer: None,
                responders: &responders,
            })
            .map_err(Error::from)?;
    }
    let query = Query {
        interval: revocation::Interval {
            lower: None,
            upper: evidence.now,
        },
        now: evidence.now,
        utc: evidence.utc,
        max_freshness_seconds: evidence.max_freshness_seconds,
    };
    let verifier = session.revocation_verifier();
    let context = ValidationContext {
        execution: memory,
        interval: Interval::at_instant(evidence.now),
        policy: Policy::default(),
        bounds: session.certificate_path_bounds(),
        verifier: &verifier,
        watch: &(),
        recognizer: &(),
    };
    let digest = session.cms_provider();
    let assess = |sources: &[Source<'_, 'd>]| {
        revocation::assess(path, member, sources, &query, &context, &verifier, &digest)
            .map_err(status_error)
    };
    let (assessment, kept) = match assess(&sources) {
        Ok(assessment) => (assessment, None),
        Err(error) if is_status_unusable(&error) => {
            let kept = usable(&sources, evidence, |source| assess(source).map(drop))?;
            let mut left = memory.vector();
            for position in &kept {
                left.try_push(sources[*position]).map_err(Error::from)?;
            }
            (assess(&left)?, Some(kept))
        }
        Err(error) => return Err(error),
    };
    let position = |source: usize| kept.as_ref().map_or(source, |kept| kept[source]);
    let status = assessment.status();
    let Stated {
        issuers,
        records,
        relied,
    } = records(
        assessment.statements(),
        status,
        authorities,
        evidence,
        position,
    )?;
    let signer = member + 1 == path.members().len();
    let maximum = evidence.max_freshness_seconds;
    let retry = retry(status, assessment.statements(), signer, maximum);
    Ok(MemberStatus {
        status,
        expiry: assessment.expiry_evidence(),
        issuers,
        records,
        relied,
        retry: retry.map(|(when, source)| Retry {
            when,
            source: position(source),
            of_signer: signer,
        }),
    })
}

/// Who may sign an OCSP response about a certificate of `issuer`, besides the
/// issuer: whom the caller configured for it, and the delegates with a path
/// among `others`.
fn responders<'p, 'd>(
    issuer: Option<&Certificate<'_>>,
    others: &'p [CheckedPath<'d>],
    evidence: &Evidence<'d>,
) -> Result<OwnedVec<Responder<'p, 'd>>, Error> {
    let mut responders = evidence.memory.vector();
    for (entry, certificate) in evidence.responders.iter().zip(evidence.configured) {
        if issuer.is_some_and(|issuer| issuer.as_bytes() == entry.issuer) {
            responders.try_push(Responder::Configured {
                certificate,
                key: EffectiveKey::standing(certificate.tbs().public_key()),
            })?;
        }
    }
    for path in others {
        // A delegate without id-pkix-ocsp-nocheck and without an assessment
        // of its own leaves its response unusable (RFC 6960 §4.2.2.2.1).
        responders.try_push(Responder::Delegate {
            path,
            revocation: None,
        })?;
    }
    Ok(responders.into_owned())
}

/// The positions of the `sources` that can be assessed at all. One the
/// document carries and that cannot be, because it uses a hash the policy
/// refuses or states a time outside the UTC table, is no evidence, as if the
/// document had left it out. One the caller supplied may be what revokes, so
/// it is not passed over: its error is the answer.
fn usable<'d>(
    sources: &[Source<'_, 'd>],
    evidence: &Evidence<'d>,
    assess: impl Fn(&[Source<'_, 'd>]) -> Result<(), StatusError>,
) -> Result<OwnedVec<usize>, StatusError> {
    let (lists, responses) = evidence.supplied;
    let mut kept = evidence.memory.vector();
    let supplied = lists.iter().chain(responses);
    for (position, (source, supplied)) in sources.iter().zip(supplied).enumerate() {
        match assess(core::slice::from_ref(source)) {
            Ok(()) => kept.try_push(position).map_err(Error::from)?,
            Err(error) if !supplied && is_status_unusable(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(kept.into_owned())
}

/// What the statements about one member amount to, as in [`MemberStatus`].
struct Stated<'d> {
    issuers: OwnedVec<RevocationIssuer>,
    records: OwnedVec<Record<'d>>,
    relied: Option<usize>,
}

/// The validity of the issuer of every authenticated statement and of the
/// complete CRL a delta was read with, and the statements that clear or
/// revoke, whose sources are at `position`. They make the `status`.
fn records<'d>(
    statements: &[Statement<'d>],
    status: Status,
    authorities: &Authorities<'_, 'd>,
    evidence: &Evidence<'d>,
    position: impl Fn(usize) -> usize,
) -> Result<Stated<'d>, Error> {
    let memory = evidence.memory;
    let (mut issuers, mut records) = (memory.vector(), memory.vector());
    let mut relied = None;
    for (index, statement) in statements.iter().enumerate() {
        let Some(authentication) = statement.authentication else {
            continue;
        };
        let (signer, base_signer) = signers(authentication);
        // §5.2.6.4 step 8 is about the issuer of each of the data used, and
        // the complete CRL of a delta is one of them.
        for signer in [signer].into_iter().chain(base_signer) {
            let own = validity(signer);
            issuers.try_push(RevocationIssuer {
                not_before: own.not_before,
                not_after: own.not_after,
            })?;
        }
        let (revoked, is_partial) = match statement.finding {
            Finding::NotRevoked(reasons) => (None, !reasons.is_complete()),
            Finding::Revoked(revoked) => (Some((revoked.at.instant(), revoked.reason)), false),
            _ => continue,
        };
        let delegation = |signer| match authentication {
            // The caller trusts it by configuration, whatever path it has.
            revocation::Authentication::Ocsp {
                authority: AuthoritySource::Configured,
                ..
            } => Ok(None),
            _ => authorities.delegation(signer, evidence),
        };
        let source = |index, signer| {
            SignedSource::new(position(index), signer, delegation(signer)?, evidence)
        };
        if matches!(status, Status::NotRevoked { basis, .. } if basis == index) {
            relied = Some(records.len());
        }
        // A delta's finding stands only with its complete CRL.
        let base = match statement.sources.base.zip(base_signer) {
            Some((base, signer)) => Some(source(base, signer)?),
            None => None,
        };
        records.try_push(Record {
            source: source(statement.sources.primary, signer)?,
            base,
            issued: statement.issued.instant(),
            fresh_before: fresh_before(statement, evidence.max_freshness_seconds),
            revoked,
            is_partial,
        })?;
    }
    Ok(Stated {
        issuers: issuers.into_owned(),
        records: records.into_owned(),
        relied,
    })
}

/// The candidate signers of one CRL.
type CrlSigners<'p, 'd> = OwnedVec<CrlAuthority<'p, 'd>>;

/// Which checked authorities could have signed each supplied CRL.
fn crl_authorities<'p, 'd>(
    path: &CheckedPath<'d>,
    authorities: &'p [CheckedPath<'d>],
    evidence: &Evidence<'d>,
) -> Result<OwnedVec<CrlSigners<'p, 'd>>, Error> {
    let memory = evidence.memory;
    let mut lists = memory.vector();
    for list in evidence.lists {
        let issuer = list.tbs().issuer();
        let names = |certificate: &Certificate<'_>| {
            readable(issuer.matches(certificate.tbs().subject(), memory))
                .map(|matches| matches.unwrap_or(false))
        };
        let mut found = memory.vector();
        if let Some(anchor) = path.anchor().certificate()
            && names(anchor)?
        {
            found.try_push(CrlAuthority::Anchor)?;
        }
        for authority in authorities {
            if let Some(target) = authority.members().last()
                && names(target.certificate())?
            {
                found.try_push(CrlAuthority::Path(authority))?;
            }
        }
        lists.try_push(found.into_owned())?;
    }
    Ok(lists.into_owned())
}

/// The authenticated signer of a statement, and of its complete CRL when a
/// delta made it.
fn signers(
    authentication: revocation::Authentication<'_>,
) -> (&Certificate<'_>, Option<&Certificate<'_>>) {
    match authentication {
        revocation::Authentication::Crl {
            signer,
            base_signer,
        } => (signer, base_signer),
        revocation::Authentication::Ocsp { signer, .. } => (signer, None),
    }
}

/// The exclusive end of `statement`'s freshness: the caller's maximum after
/// its issuance, else its `nextUpdate` (EN 319 102-1 V1.4.1 §5.2.5.4).
fn fresh_before(statement: &Statement<'_>, max_freshness_seconds: Option<u64>) -> Option<Instant> {
    let Some(maximum) = max_freshness_seconds else {
        return statement.next_update.map(Time::instant);
    };
    let issued = statement.issued.instant();
    let end = issued.seconds().checked_add_unsigned(maximum)?;
    Instant::new(end, issued.nanos())
}

/// When a status that is stale or on hold is worth asking again.
fn retry(
    status: Status,
    statements: &[Statement<'_>],
    signer: bool,
    max_freshness_seconds: Option<u64>,
) -> Option<(RevocationRetry, usize)> {
    let (retry, statement) = match status {
        Status::NotFresh { basis } => {
            let statement = statements.get(basis)?;
            let retry = RevocationRetry::Freshness {
                fresh_before: fresh_before(statement, max_freshness_seconds),
                retry_at: statement.next_update.map(Time::instant),
            };
            (retry, statement)
        }
        Status::OnHold { basis } if signer => {
            let statement = statements.get(basis)?;
            let Finding::Revoked(revoked) = statement.finding else {
                return None;
            };
            let retry = RevocationRetry::Suspension {
                from: revoked.at.instant(),
                retry_at: statement.next_update.map(Time::instant),
            };
            (retry, statement)
        }
        _ => return None,
    };
    Some((retry, statement.sources.primary))
}
