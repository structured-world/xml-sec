//! The inputs of the long-term validation process (EN 319 102-1 V1.4.1
//! §5.6.3) for one signature. The shared process decides.

use super::TrustedAnchor;
use super::catalogue::{Catalogue, sort};
use super::chains::{
    ChainFacts, History, MemberRecords, PathFacts, Record, Retry, SignedSource, validity,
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
    fn new(
        source: &SignedSource<'_>,
        delegates: &mut OwnedVec<PastDelegate>,
        catalogue: &Catalogue<'_>,
        memory: &Memory,
    ) -> Result<Self, Error> {
        Ok(Self {
            crypto: crypto_of(catalogue.source(source.position), source.material, memory)?,
            delegate: delegate(source, delegates, catalogue, memory)?,
        })
    }

    fn delegated<'m>(
        &self,
        candidates: &'m [Candidate<'m>],
        model: ValidityModel,
    ) -> Option<Delegated<'m>> {
        self.delegate.map(|delegate| Delegated {
            candidates: slice::from_ref(&candidates[delegate]),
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
    /// The statement as the process reads it, where `candidates` are the paths
    /// of the chain's delegates.
    fn view<'m>(
        &'m self,
        candidates: &'m [Candidate<'m>],
        model: ValidityModel,
    ) -> RevocationData<'m> {
        let base = self.statement.base.zip(self.base.as_ref());
        RevocationData {
            base: base.map(|(base, source)| BaseCrl {
                crypto: &source.crypto,
                delegated: source.delegated(candidates, model),
                ..base
            }),
            crypto: &self.primary.crypto,
            delegated: self.primary.delegated(candidates, model),
            ..self.statement
        }
    }
}

/// A signer of status data on a path of its own, which branches off the chain.
struct PastDelegate {
    signer: Object,
    validity: Validity,
    /// What the signature on its certificate rests on.
    crypto: OwnedVec<CryptoObject>,
    /// How many members of the chain are above it.
    issuers: usize,
}

/// One member of a historical chain: what its signature rests on and the
/// statements about it.
struct PastMember {
    object: Object,
    crypto: OwnedVec<CryptoObject>,
    data: OwnedVec<PastStatement>,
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

/// The position among `delegates`, which it joins, of a signer of `source` on
/// a path of its own. That path is the same for all the signer's sources.
fn delegate(
    source: &SignedSource<'_>,
    delegates: &mut OwnedVec<PastDelegate>,
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<Option<usize>, Error> {
    let Some(delegation) = source.delegation else {
        return Ok(None);
    };
    let signer = on_path(source.signer, catalogue, memory)?;
    for (position, known) in delegates.iter().enumerate() {
        memory.charge_work(1)?;
        if known.signer == signer {
            return Ok(Some(position));
        }
    }
    delegates.try_push(PastDelegate {
        signer,
        validity: delegation.validity,
        crypto: crypto_of(signer, delegation.material, memory)?,
        issuers: delegation.issuers,
    })?;
    Ok(Some(delegates.len() - 1))
}

/// The statements about one member. One whose signer has no object cannot be
/// proven in the past, and a delta stands only with its complete CRL.
fn data(
    records: &[Record<'_>],
    delegates: &mut OwnedVec<PastDelegate>,
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<OwnedVec<PastStatement>, Error> {
    let mut found = memory.vector();
    for record in records {
        let signer = record.source.signer;
        let Some((issuer, issuer_validity)) = catalogue.certificate(signer, memory)? else {
            continue;
        };
        let (base, base_source) = match &record.base {
            Some(base) => {
                let signer = catalogue.certificate(base.signer, memory)?;
                let Some((issuer, issuer_validity)) = signer else {
                    continue;
                };
                let statement = BaseCrl {
                    object: catalogue.source(base.position),
                    issuer,
                    issuer_validity,
                    crypto: &[],
                    delegated: None,
                };
                let source = PastSource::new(base, delegates, catalogue, memory)?;
                (Some(statement), Some(source))
            }
            None => (None, None),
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
            primary: PastSource::new(&record.source, delegates, catalogue, memory)?,
            base: base_source,
        })?;
    }
    Ok(found.into_owned())
}

fn members(
    records: &[MemberRecords<'_>],
    delegates: &mut OwnedVec<PastDelegate>,
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<OwnedVec<PastMember>, Error> {
    let mut found = memory.vector();
    for member in records {
        let object = on_path(member.certificate, catalogue, memory)?;
        found.try_push(PastMember {
            object,
            crypto: crypto_of(object, member.material, memory)?,
            data: data(&member.records, delegates, catalogue, memory)?,
        })?;
    }
    Ok(found.into_owned())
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
    let mut delegates = memory.vector().into_owned();
    // §5.6.2.4.4 steps 3 and 5 recover a suspension or staleness of the target
    // certificate only, not of an authority.
    let retry = chain.retry.filter(|retry| retry.of_signer);
    Ok(PastChain {
        // A chain that held while its members were valid is a candidate
        // whatever the validation time says of it (§5.6.2.1).
        chain: Chain::Valid,
        anchor: chain.route.anchor,
        validity: history.validity,
        members: members(&history.members, &mut delegates, catalogue, memory)?,
        delegates,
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

/// One list for each part of each chain: its members or its delegates.
type Nested<T> = OwnedVec<OwnedVec<OwnedVec<T>>>;

/// What the process reads of one signed object.
struct Read<'m> {
    candidates: OwnedVec<Candidate<'m>>,
    current: OwnedVec<Option<PathEvidence<'m>>>,
    affected: OwnedVec<CryptoObject>,
}

impl LongTerm<'_> {
    /// What `read` makes of each one that is there.
    fn each<'f, F, T>(
        &self,
        from: &'f [Option<F>],
        read: impl Fn(&'f F) -> Result<T, Error>,
    ) -> Result<OwnedVec<Option<T>>, Error> {
        let mut found = self.memory.vector();
        for item in from {
            found.try_push(item.as_ref().map(&read).transpose()?)?;
        }
        Ok(found.into_owned())
    }

    /// The path of each delegate, issuer to target. Nothing says whether the
    /// delegate itself was revoked. The members above it are on the chain too,
    /// and there the process judges what the statuses say of them.
    fn delegate_members<'m>(&self, past: &'m Past) -> Result<Nested<Member<'m>>, Error> {
        let mut chains = self.memory.vector();
        for chain in &past.chains {
            let mut delegates = self.memory.vector();
            for delegate in &chain.delegates {
                let above = chain.members[..delegate.issuers].iter();
                let above = above.map(|member| (member.object, &member.crypto));
                let mut members = self.memory.vector();
                for (object, crypto) in above.chain([(delegate.signer, &delegate.crypto)]) {
                    members.try_push(Member {
                        object,
                        crypto,
                        revocations: RevocationCheck::Waived,
                    })?;
                }
                delegates.try_push(members.into_owned())?;
            }
            chains.try_push(delegates.into_owned())?;
        }
        Ok(chains.into_owned())
    }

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

    fn delegate_candidates<'m>(
        &self,
        past: &Past,
        members: &'m Nested<Member<'m>>,
    ) -> Result<OwnedVec<OwnedVec<Candidate<'m>>>, Error> {
        let mut chains = self.memory.vector();
        for (chain, members) in past.chains.iter().zip(members) {
            let mut candidates = self.memory.vector();
            for (delegate, members) in chain.delegates.iter().zip(members) {
                candidates.try_push(self.candidate(chain, delegate.validity, members))?;
            }
            chains.try_push(candidates.into_owned())?;
        }
        Ok(chains.into_owned())
    }

    /// The statements about each member, by signers with these `delegates`.
    fn statements<'m>(
        &self,
        past: &'m Past,
        delegates: &'m [OwnedVec<Candidate<'m>>],
    ) -> Result<Nested<RevocationData<'m>>, Error> {
        let mut chains = self.memory.vector();
        for (chain, delegates) in past.chains.iter().zip(delegates) {
            let mut members = self.memory.vector();
            for member in &chain.members {
                let mut statements = self.memory.vector();
                for statement in &member.data {
                    statements.try_push(statement.view(delegates, self.model))?;
                }
                members.try_push(statements.into_owned())?;
            }
            chains.try_push(members.into_owned())?;
        }
        Ok(chains.into_owned())
    }

    fn members<'m>(
        &self,
        past: &'m Past,
        statements: &'m Nested<RevocationData<'m>>,
    ) -> Result<OwnedVec<OwnedVec<Member<'m>>>, Error> {
        let mut chains = self.memory.vector();
        for (chain, statements) in past.chains.iter().zip(statements) {
            let mut members = self.memory.vector();
            for (member, statements) in chain.members.iter().zip(statements) {
                members.try_push(Member {
                    object: member.object,
                    crypto: &member.crypto,
                    revocations: RevocationCheck::Required(statements),
                })?;
            }
            chains.try_push(members.into_owned())?;
        }
        Ok(chains.into_owned())
    }

    /// What each chain of the current process recorded about the signer.
    fn current<'m>(
        &self,
        past: &Past,
        statements: &'m Nested<RevocationData<'m>>,
    ) -> Result<OwnedVec<Option<PathEvidence<'m>>>, Error> {
        let mut current = self.memory.vector();
        for position in &past.current {
            current.try_push(position.map(|position| {
                let chain = &past.chains[position];
                // The last member is the signer.
                let own = statements[position].last().map_or(&[][..], |own| own);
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

    fn read<'m>(
        &self,
        past: &Past,
        statements: &'m Nested<RevocationData<'m>>,
        members: &'m [OwnedVec<Member<'m>>],
    ) -> Result<Read<'m>, Error> {
        let mut candidates = self.memory.vector();
        for (chain, members) in past.chains.iter().zip(members) {
            candidates.try_push(self.candidate(chain, chain.validity, members))?;
        }
        Ok(Read {
            candidates: candidates.into_owned(),
            current: self.current(past, statements)?,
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
        let mut pasts = memory.vector();
        for past in core::iter::once(Some(signer)).chain(tokens.iter().map(|t| t.past.as_ref())) {
            pasts.try_push(past)?;
        }
        let delegates = self.each(&pasts, |past| Ok((*past, self.delegate_members(past)?)))?;
        let delegates = self.each(&delegates, |(past, members)| {
            Ok((*past, self.delegate_candidates(past, members)?))
        })?;
        let statements = self.each(&delegates, |(past, delegates)| {
            Ok((*past, self.statements(past, delegates)?))
        })?;
        let members = self.each(&statements, |(past, statements)| {
            Ok((*past, statements, self.members(past, statements)?))
        })?;
        let read = self.each(&members, |(past, statements, members)| {
            Ok((*past, self.read(past, statements, members)?))
        })?;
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
