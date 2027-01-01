//! The inputs of the long-term validation process (EN 319 102-1 V1.4.1
//! §5.6.3) for one signature. The shared process decides.

use super::TrustedAnchor;
use super::catalogue::{Catalogue, sort};
use super::chains::{
    ChainFacts, Delegation, History, MemberRecords, PathFacts, Record, Retry, SignedSource,
    SignerRecords, validity,
};
use super::material::IssuedMaterial;
use crate::Error;
use core::slice;
use structured_asn1::memory::{Memory, OwnedVec};
use structured_ltv::pki::status::Status;
use structured_ltv::validation::long_term::{
    self, BaseCrl, Candidate, Covered, CryptoObject, Decision, Delegated, Inputs, Member, Object,
    PathEvidence, Report, RetryCause, Revocation, RevocationCheck, RevocationData, Signature,
    Timestamp, Validity, ValidityModel,
};
use structured_ltv::validation::{Chain, Facts, Hash, Material, Requirements, RevocationRetry};
use structured_pkix::Certificate;
use structured_pkix::temporal::Instant;

#[cfg(test)]
mod tests;

/// One of the sources of a statement: what its signature rests on, and the
/// position of its signer among the delegates of the chain, for one that is
/// not on the chain itself.
struct PastSource {
    crypto: OwnedVec<CryptoObject>,
    delegate: Option<usize>,
}

impl PastSource {
    fn delegated<'m>(
        &self,
        delegates: &[Option<&'m Candidate<'m>>],
        model: ValidityModel,
    ) -> Option<Delegated<'m>> {
        self.delegate.map(|delegate| Delegated {
            candidates: slice::from_ref(delegates[delegate].expect("its turn was earlier")),
            model,
        })
    }
}

/// One statement about a member, and its sources, which the statement itself
/// is without.
struct PastStatement {
    statement: RevocationData<'static>,
    primary: PastSource,
    /// The complete CRL of a delta.
    base: Option<PastSource>,
}

impl PastStatement {
    /// The statement as the process reads it, where `delegates` are the paths
    /// of the chain's delegates.
    fn view<'m>(
        &'m self,
        delegates: &[Option<&'m Candidate<'m>>],
        model: ValidityModel,
    ) -> RevocationData<'m> {
        let base = self.statement.base.zip(self.base.as_ref());
        RevocationData {
            base: base.map(|(base, source)| BaseCrl {
                crypto: &source.crypto,
                delegated: source.delegated(delegates, model),
                ..base
            }),
            crypto: &self.primary.crypto,
            delegated: self.primary.delegated(delegates, model),
            ..self.statement
        }
    }
}

/// One member of a historical path: what its signature rests on and the
/// statements about it.
struct PastMember {
    object: Object,
    crypto: OwnedVec<CryptoObject>,
    data: OwnedVec<PastStatement>,
}

/// A signer of status data on a path of its own, which branches off the chain.
struct PastDelegate {
    signer: PastMember,
    validity: Validity,
    /// How many members of the chain are above it.
    issuers: usize,
    /// Whether the constraints waive its own revocation status.
    exempt: bool,
}

// The turns things are established in. What is said of one rests on signers
// with an earlier turn only, so that no status is its own evidence by way of
// others: first the exempt delegates below the anchor, then the others there,
// then the first member of the chain, and so on below it.

/// The turn of the member at `position` of a chain.
const fn member_turn(position: usize) -> usize {
    3 * position + 2
}

/// The turn of a delegate with this many `issuers` on the chain.
const fn delegate_turn(issuers: usize, exempt: bool) -> usize {
    3 * issuers + if exempt { 0 } else { 1 }
}

impl PastDelegate {
    fn turn(&self) -> usize {
        delegate_turn(self.issuers, self.exempt)
    }
}

/// One historical chain with its members, issuer to target.
struct PastChain {
    chain: Chain,
    anchor: usize,
    validity: Validity,
    members: OwnedVec<PastMember>,
    delegates: OwnedVec<PastDelegate>,
    /// The sources that now say a member is not revoked.
    relied: OwnedVec<CryptoObject>,
    /// When a CA of the chain was revoked.
    revoked_authority: Option<Instant>,
    /// When the signer's own status is worth asking again, and the source
    /// that says so.
    retry: Option<(RevocationRetry, Object)>,
}

impl PastChain {
    /// The delegates of this `turn`, with their positions.
    fn delegates_at(&self, turn: usize) -> impl Iterator<Item = (usize, &PastDelegate)> {
        let delegates = self.delegates.iter().enumerate();
        delegates.filter(move |(_, delegate)| delegate.turn() == turn)
    }

    /// The member of this `turn`.
    fn member_at(&self, turn: usize) -> Option<&PastMember> {
        let mut members = self.members.iter().enumerate();
        let found = members.find(|(position, _)| member_turn(*position) == turn);
        found.map(|(_, member)| member)
    }

    /// The first turn from `turn` on that has anything.
    fn next_turn(&self, turn: usize) -> Option<usize> {
        let delegates = self.delegates.iter().map(PastDelegate::turn);
        let members = (0..self.members.len()).map(member_turn);
        delegates.chain(members).filter(|next| *next >= turn).min()
    }
}

/// The past signature validation inputs of one signed object (§5.6.2.4).
pub(super) struct Past {
    value: Object,
    validity: Validity,
    chains: OwnedVec<PastChain>,
    /// For each chain of the current process its position among `chains`,
    /// where it has a past.
    current: OwnedVec<Option<usize>>,
    /// What the value itself rests on. None where the failure may be in what
    /// has no object.
    of_value: OwnedVec<CryptoObject>,
}

/// What the signature on `object` rests on.
fn crypto_of(
    object: Object,
    material: IssuedMaterial,
    memory: &Memory,
) -> Result<OwnedVec<CryptoObject>, Error> {
    let mut found = memory.vector();
    for material in material.materials() {
        found.try_push(CryptoObject { object, material })?;
    }
    Ok(found.into_owned())
}

/// The object of a certificate that is on a path.
fn on_path(
    certificate: &Certificate<'_>,
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<Object, Error> {
    let found = catalogue.certificate(certificate, memory)?;
    let (object, _) = found.expect("a certificate on a path is catalogued");
    Ok(object)
}

/// Every signature `source` is relied on by: its own, and the one on the
/// certificate of a delegated signer.
fn relied_crypto(
    source: &SignedSource<'_>,
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<OwnedVec<CryptoObject>, Error> {
    let mut found = crypto_of(catalogue.source(source.position), source.material, memory)?;
    if let Some(delegation) = source.delegation {
        let signer = on_path(source.signer, catalogue, memory)?;
        found.try_extend_from_slice(&crypto_of(signer, delegation.material, memory)?)?;
    }
    Ok(found)
}

/// Reads the statements about the members of one chain, and about those of
/// their `signers` that are on a path of their own.
struct Statements<'s> {
    signers: &'s [SignerRecords<'s>],
    catalogue: &'s Catalogue<'s>,
    memory: &'s Memory,
    /// The delegates read so far.
    delegates: OwnedVec<PastDelegate>,
}

impl Statements<'_> {
    /// `source` of a statement about something of this `turn`, unless its
    /// signer has a later one.
    fn source(
        &mut self,
        source: &SignedSource<'_>,
        turn: usize,
    ) -> Result<Option<PastSource>, Error> {
        let object = self.catalogue.source(source.position);
        let delegate = match &source.delegation {
            None => None,
            Some(own) if delegate_turn(own.issuers, own.exempt) >= turn => return Ok(None),
            Some(own) => Some(self.delegate(source.signer, own)?),
        };
        Ok(Some(PastSource {
            crypto: crypto_of(object, source.material, self.memory)?,
            delegate,
        }))
    }

    /// The position of `signer` among the delegates, which it joins. Its path
    /// is the same for all its sources.
    fn delegate(
        &mut self,
        signer: &Certificate<'_>,
        delegation: &Delegation,
    ) -> Result<usize, Error> {
        let (issuers, exempt) = (delegation.issuers, delegation.exempt);
        let object = on_path(signer, self.catalogue, self.memory)?;
        for (position, known) in self.delegates.iter().enumerate() {
            self.memory.charge_work(1)?;
            if known.signer.object == object && known.exempt == exempt {
                return Ok(position);
            }
        }
        // What nobody says of a signer that is not exempt stays unsaid: the
        // process then does not use what it signed.
        let mut own = None;
        if !exempt {
            for known in self.signers {
                if on_path(known.certificate, self.catalogue, self.memory)? == object {
                    own = Some(&known.records);
                }
            }
        }
        let data = match own {
            Some(records) => self.data(records, delegate_turn(issuers, exempt), Some(object))?,
            None => self.memory.vector().into_owned(),
        };
        self.delegates.try_push(PastDelegate {
            signer: PastMember {
                object,
                crypto: crypto_of(object, delegation.material, self.memory)?,
                data,
            },
            validity: delegation.validity,
            issuers,
            exempt,
        })?;
        Ok(self.delegates.len() - 1)
    }

    /// The statements about something of this `turn`, without those by
    /// `itself`. One whose signer has no object cannot be proven in the past,
    /// and a delta stands only with its complete CRL.
    fn data(
        &mut self,
        records: &[Record<'_>],
        turn: usize,
        itself: Option<Object>,
    ) -> Result<OwnedVec<PastStatement>, Error> {
        let (catalogue, memory) = (self.catalogue, self.memory);
        let signed_by = |source: &SignedSource<'_>| -> Result<_, Error> {
            let signer = catalogue.certificate(source.signer, memory)?;
            Ok(signer.filter(|(signer, _)| Some(*signer) != itself))
        };
        let mut found = memory.vector();
        for record in records {
            let Some((issuer, issuer_validity)) = signed_by(&record.source)? else {
                continue;
            };
            let (base, base_source) = match &record.base {
                Some(base) => {
                    let Some((issuer, issuer_validity)) = signed_by(base)? else {
                        continue;
                    };
                    let statement = BaseCrl {
                        object: catalogue.source(base.position),
                        issuer,
                        issuer_validity,
                        crypto: &[],
                        delegated: None,
                    };
                    let Some(source) = self.source(base, turn)? else {
                        continue;
                    };
                    (Some(statement), Some(source))
                }
                None => (None, None),
            };
            let Some(primary) = self.source(&record.source, turn)? else {
                continue;
            };
            found.try_push(PastStatement {
                statement: RevocationData {
                    object: catalogue.source(record.source.position),
                    base,
                    issuer,
                    issuer_validity,
                    issued: record.issued,
                    fresh_before: record.fresh_before,
                    status: match record.revoked {
                        None => Revocation::Clear,
                        Some((at, reason)) => Revocation::Revoked { at, reason },
                    },
                    reasons: record.reasons,
                    crypto: &[],
                    delegated: None,
                },
                primary,
                base: base_source,
            })?;
        }
        Ok(found.into_owned())
    }

    fn members(&mut self, records: &[MemberRecords<'_>]) -> Result<OwnedVec<PastMember>, Error> {
        let mut found = self.memory.vector();
        for (position, member) in records.iter().enumerate() {
            let object = on_path(member.certificate, self.catalogue, self.memory)?;
            found.try_push(PastMember {
                object,
                crypto: crypto_of(object, member.material, self.memory)?,
                data: self.data(&member.records, member_turn(position), None)?,
            })?;
        }
        Ok(found.into_owned())
    }
}

/// When the first revoked CA of `chain` was revoked.
fn revoked_authority(chain: &ChainFacts<'_>) -> Option<Instant> {
    chain.statuses.iter().find_map(|status| match status {
        Status::Revoked { revoked, .. } => Some(revoked.at.instant()),
        _ => None,
    })
}

/// What `chain` with this `history` is to past validation.
fn past_chain(
    chain: &ChainFacts<'_>,
    history: &History<'_>,
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<PastChain, Error> {
    let mut relied = memory.vector();
    for source in &chain.relied {
        relied.try_extend_from_slice(&relied_crypto(source, catalogue, memory)?)?;
    }
    let mut statements = Statements {
        signers: &history.signers,
        catalogue,
        memory,
        delegates: memory.vector().into_owned(),
    };
    let members = statements.members(&history.members)?;
    // §5.6.2.4.4 steps 3 and 5 recover a suspension or staleness of the target
    // certificate only, not of an authority.
    let retry = chain.retry.filter(|retry| retry.of_signer);
    Ok(PastChain {
        // A chain that held while its members were valid is a candidate
        // whatever the validation time says of it (§5.6.2.1).
        chain: Chain::Valid,
        anchor: chain.route.anchor,
        validity: history.validity,
        members,
        delegates: statements.delegates,
        relied: relied.into_owned(),
        revoked_authority: revoked_authority(chain),
        retry: retry.map(|Retry { when, source, .. }| (when, catalogue.source(source))),
    })
}

/// The past validation inputs of the object `value`, which rests on
/// `materials`, signed by `target` with these `paths`. Without materials no
/// proof recovers a failure of the constraints on algorithms.
pub(super) fn past(
    value: Object,
    materials: &[Material],
    target: &Certificate<'_>,
    paths: &PathFacts<'_>,
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<Past, Error> {
    let (mut chains, mut current) = (memory.vector(), memory.vector());
    for chain in &paths.chains {
        let Some(history) = &chain.history else {
            current.try_push(None)?;
            continue;
        };
        current.try_push(Some(chains.len()))?;
        chains.try_push(past_chain(chain, history, catalogue, memory)?)?;
    }
    let mut of_value = memory.vector();
    for material in materials {
        of_value.try_push(CryptoObject {
            object: value,
            material: *material,
        })?;
    }
    Ok(Past {
        value,
        validity: validity(target),
        chains: chains.into_owned(),
        current: current.into_owned(),
        of_value: of_value.into_owned(),
    })
}

/// One timestamp token the process can place.
pub(super) struct Token {
    /// Its position among the signature's tokens.
    pub(super) ordinal: usize,
    /// The latest instant its generation may have happened at.
    pub(super) generated: Instant,
    pub(super) not_before: Option<Instant>,
    pub(super) imprint: Hash,
    pub(super) current: Decision,
    /// The chain of its authority that `current` names.
    pub(super) current_path: Option<usize>,
    pub(super) covered: OwnedVec<Covered>,
    /// Its authority's past validation inputs, for a token whose own checks
    /// held.
    pub(super) past: Option<Past>,
}

/// What the process reads besides the current facts.
pub(super) struct LongTerm<'l> {
    pub(super) requirements: &'l Requirements<'l>,
    pub(super) anchors: &'l [TrustedAnchor<'l>],
    pub(super) model: ValidityModel,
    pub(super) catalogue: &'l Catalogue<'l>,
    pub(super) memory: &'l Memory,
}

/// What the process reads of one chain.
struct ChainView<'m> {
    /// Its members down to the last turn so far.
    members: OwnedVec<Member<'m>>,
    /// The path of each delegate whose turn was.
    delegates: OwnedVec<Option<&'m Candidate<'m>>>,
}

impl<'m> ChainView<'m> {
    /// The statements about its last member, which is the signer.
    fn of_signer(&self) -> &'m [RevocationData<'m>] {
        match self.members.last().map(|member| member.revocations) {
            Some(RevocationCheck::Required(statements)) => statements,
            _ => &[],
        }
    }
}

/// What the process reads of one signed object.
struct Read<'m> {
    candidates: OwnedVec<Candidate<'m>>,
    current: OwnedVec<Option<PathEvidence<'m>>>,
    affected: OwnedVec<CryptoObject>,
}

impl LongTerm<'_> {
    fn candidate<'m>(
        &self,
        chain: &PastChain,
        validity: Validity,
        members: &'m [Member<'m>],
    ) -> Candidate<'m> {
        let anchor = &self.anchors[chain.anchor];
        Candidate {
            chain: chain.chain,
            recognized: anchor.recognized_in_past,
            anchor_sunset: anchor.sunset,
            validity,
            members,
        }
    }

    /// What is said of `member` by the chain's `delegates`, or by others.
    fn statements<'m>(
        &self,
        member: &'m PastMember,
        delegates: &[Option<&'m Candidate<'m>>],
    ) -> Result<OwnedVec<RevocationData<'m>>, Error> {
        let mut statements = self.memory.vector();
        for statement in &member.data {
            statements.try_push(statement.view(delegates, self.model))?;
        }
        Ok(statements.into_owned())
    }

    /// `then` over `chains` as the process reads them, where `known` is what
    /// was built of each before this `turn`. What a turn builds refers to what
    /// the earlier ones did, so each keeps its own until `then` is done. There
    /// are at most three for each member of the longest chain.
    fn in_turns<R>(
        &self,
        chains: &[&PastChain],
        turn: usize,
        known: &[ChainView<'_>],
        then: &dyn Fn(&[ChainView<'_>]) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let next = chains.iter().filter_map(|chain| chain.next_turn(turn));
        let Some(turn) = next.min() else {
            return then(known);
        };
        let memory = self.memory;
        let mut statements = memory.vector();
        for (chain, view) in chains.iter().zip(known) {
            let delegates = chain.delegates_at(turn).map(|(_, own)| &own.signer);
            let mut found = memory.vector();
            for member in delegates.chain(chain.member_at(turn)) {
                found.try_push(self.statements(member, &view.delegates)?)?;
            }
            statements.try_push(found.into_owned())?;
        }
        let mut paths = memory.vector();
        for ((chain, view), statements) in chains.iter().zip(known).zip(&statements) {
            let mut found = memory.vector();
            for ((_, delegate), own) in chain.delegates_at(turn).zip(statements) {
                let mut path = memory.vector();
                path.try_extend_from_slice(&view.members[..delegate.issuers])?;
                path.try_push(Member {
                    object: delegate.signer.object,
                    crypto: &delegate.signer.crypto,
                    revocations: if delegate.exempt {
                        RevocationCheck::Waived
                    } else {
                        RevocationCheck::Required(own)
                    },
                })?;
                found.try_push(path.into_owned())?;
            }
            paths.try_push(found.into_owned())?;
        }
        let mut candidates = memory.vector();
        for (chain, paths) in chains.iter().zip(&paths) {
            let mut found = memory.vector();
            for ((_, delegate), path) in chain.delegates_at(turn).zip(paths) {
                found.try_push(self.candidate(chain, delegate.validity, path))?;
            }
            candidates.try_push(found.into_owned())?;
        }
        let mut views = memory.vector();
        for (index, (chain, view)) in chains.iter().zip(known).enumerate() {
            let (mut members, mut delegates) = (memory.vector(), memory.vector());
            members.try_extend_from_slice(&view.members)?;
            if let Some(member) = chain.member_at(turn) {
                members.try_push(Member {
                    object: member.object,
                    crypto: &member.crypto,
                    revocations: RevocationCheck::Required(&statements[index][0]),
                })?;
            }
            delegates.try_extend_from_slice(&view.delegates)?;
            for ((position, _), path) in chain.delegates_at(turn).zip(&candidates[index]) {
                delegates[position] = Some(path);
            }
            views.try_push(ChainView {
                members: members.into_owned(),
                delegates: delegates.into_owned(),
            })?;
        }
        self.in_turns(chains, turn + 1, &views, then)
    }

    /// What each chain of the current process recorded about the signer.
    fn current<'m>(
        &self,
        past: &Past,
        views: &[ChainView<'m>],
    ) -> Result<OwnedVec<Option<PathEvidence<'m>>>, Error> {
        let mut current = self.memory.vector();
        for position in &past.current {
            current.try_push(position.map(|position| {
                let chain = &past.chains[position];
                let own = views[position].of_signer();
                let retry = match chain.retry {
                    Some((RevocationRetry::Suspension { retry_at, .. }, _)) => {
                        RetryCause::Suspension { retry_at }
                    }
                    Some((RevocationRetry::Freshness { retry_at, .. }, source)) => {
                        own.iter().find(|record| record.object == source).map_or(
                            RetryCause::Other,
                            |record| RetryCause::Freshness { record, retry_at },
                        )
                    }
                    None => RetryCause::Other,
                };
                PathEvidence {
                    revoked_ca_at: chain.revoked_authority,
                    revocations: own,
                    retry,
                }
            }))?;
        }
        Ok(current.into_owned())
    }

    /// Each object an algorithm the constraints judge was used in: they all
    /// have to be proven while it was reliable (§5.6.2.4.4 step 4). Which
    /// chain the constraints refused is not told, so each that is a candidate
    /// has to be; one to an anchor not recognized for the past is none
    /// (§5.6.2.1).
    fn affected(&self, past: &Past) -> Result<OwnedVec<CryptoObject>, Error> {
        let mut affected = self.memory.vector();
        if past.of_value.is_empty() {
            return Ok(affected.into_owned());
        }
        affected.try_extend_from_slice(&past.of_value)?;
        for chain in &past.chains {
            if self.anchors[chain.anchor].recognized_in_past {
                for member in &chain.members {
                    affected.try_extend_from_slice(&member.crypto)?;
                }
                affected.try_extend_from_slice(&chain.relied)?;
            }
        }
        Ok(affected.into_owned())
    }

    fn read<'m>(&self, past: &Past, views: &'m [ChainView<'m>]) -> Result<Read<'m>, Error> {
        let mut candidates = self.memory.vector();
        for (chain, view) in past.chains.iter().zip(views) {
            candidates.try_push(self.candidate(chain, chain.validity, &view.members))?;
        }
        Ok(Read {
            candidates: candidates.into_owned(),
            current: self.current(past, views)?,
            affected: self.affected(past)?,
        })
    }

    /// §5.6.3 over `current`, the signer's past inputs and `tokens`, which are
    /// left newest first as the report numbers them.
    pub(super) fn validate(
        &self,
        current: &Facts<'_>,
        signer: &Past,
        tokens: &mut OwnedVec<Token>,
    ) -> Result<Report<Memory>, Error> {
        let memory = self.memory;
        // Of two tokens generated at one instant, the later one of the
        // document may cover the earlier.
        sort(tokens, |one, other| {
            let order = other.generated.cmp(&one.generated);
            Ok(order.then(other.ordinal.cmp(&one.ordinal)))
        })?;
        let (mut pasts, mut chains) = (memory.vector(), memory.vector());
        let mut nothing = memory.vector();
        for past in core::iter::once(Some(signer)).chain(tokens.iter().map(|t| t.past.as_ref())) {
            pasts.try_push(past)?;
            for chain in past.into_iter().flat_map(|past| &past.chains) {
                chains.try_push(chain)?;
                let mut delegates = memory.vector();
                for _ in &chain.delegates {
                    delegates.try_push(None)?;
                }
                nothing.try_push(ChainView {
                    members: memory.vector().into_owned(),
                    delegates: delegates.into_owned(),
                })?;
            }
        }
        self.in_turns(&chains, 0, &nothing, &|views| {
            self.conclude(current, (&pasts, views), tokens)
        })
    }

    /// The report over `pasts`, the signer's and that of each of `tokens`,
    /// whose chains are `views` one after another.
    fn conclude(
        &self,
        current: &Facts<'_>,
        (pasts, views): (&[Option<&Past>], &[ChainView<'_>]),
        tokens: &[Token],
    ) -> Result<Report<Memory>, Error> {
        let memory = self.memory;
        let mut read = memory.vector();
        let mut rest = views;
        for past in pasts {
            read.try_push(match past {
                Some(past) => {
                    let (own, others) = rest.split_at(past.chains.len());
                    rest = others;
                    Some((*past, self.read(past, own)?))
                }
                None => None,
            })?;
        }
        let signature = |index: usize| {
            let (past, read) = read[index].as_ref()?;
            Some(Signature {
                value: past.value,
                validity: past.validity,
                candidates: &read.candidates,
                model: self.model,
                current: &read.current,
                affected_crypto: &read.affected,
            })
        };
        let mut timestamps = memory.vector();
        for (index, token) in tokens.iter().enumerate() {
            timestamps.try_push(Timestamp {
                object: Catalogue::token(token.ordinal),
                generated: token.generated,
                not_before: token.not_before,
                imprint: token.imprint,
                current: token.current,
                current_path: token.current_path,
                past: signature(index + 1),
                acceptance: &[],
                covered: &token.covered,
                required: false,
            })?;
        }
        let count = self.catalogue.count();
        let mut present = memory.vector();
        present.try_reserve_exact(count)?;
        for object in 0..count {
            present.try_push(Object(object))?;
        }
        let signer = signature(0).expect("the signer's own inputs come first");
        let inputs = Inputs {
            object_count: count,
            present: &present,
            initial: &[],
            current,
            signature: signer,
            records: &[],
            timestamps: &timestamps,
            has_long_term_attributes: !tokens.is_empty() || self.catalogue.has_sources(),
            require_long_term_attributes: false,
        };
        long_term::validate(&inputs, self.requirements, memory).map_err(|error| match error {
            long_term::Error::Resource(cause) => cause.into(),
            long_term::Error::ForeignObject(_) | long_term::Error::FutureTime(_) => {
                unreachable!("every object is catalogued and no later token is offered")
            }
        })
    }
}
