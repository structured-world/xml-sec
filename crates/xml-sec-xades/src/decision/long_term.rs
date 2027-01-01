//! The inputs of the long-term validation process (EN 319 102-1 V1.4.1
//! §5.6.3) for one signature. The shared process decides.

use super::TrustedAnchor;
use super::catalogue::{Catalogue, sort};
use super::chains::{ChainFacts, MemberRecords, PathFacts, Record, SignedSource, validity};
use super::material::IssuedMaterial;
use crate::Error;
use structured_asn1::memory::{Memory, OwnedVec};
use structured_ltv::pki::status::Status;
use structured_ltv::validation::long_term::{
    self, BaseCrl, Candidate, Covered, CryptoObject, Decision, Horizon, Inputs, Member, Object,
    Report, RetryCause, Revocation, RevocationCheck, RevocationData, Signature, Timestamp,
    Validity, ValidityModel,
};
use structured_ltv::validation::{Chain, Facts, Hash, Material, Requirements, RevocationRetry};
use structured_pkix::Certificate;
use structured_pkix::temporal::Instant;

#[cfg(test)]
mod tests;

/// One statement about a member and what the signatures of its source and of
/// the complete CRL of a delta rest on, which the statement itself is without.
struct PastStatement {
    statement: RevocationData<'static>,
    crypto: OwnedVec<CryptoObject>,
    base_crypto: Option<OwnedVec<CryptoObject>>,
}

impl PastStatement {
    fn view(&self) -> RevocationData<'_> {
        let base = self.statement.base.map(|base| BaseCrl {
            crypto: self.base_crypto.as_ref().map_or(&[][..], |crypto| crypto),
            ..base
        });
        RevocationData {
            base,
            crypto: &self.crypto,
            ..self.statement
        }
    }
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
    /// The sources that now say a member is not revoked.
    relied: OwnedVec<CryptoObject>,
}

/// The past signature validation inputs of one signed object (§5.6.2.4).
pub(super) struct Past {
    value: Object,
    validity: Validity,
    chains: OwnedVec<PastChain>,
    /// The position among `chains` of the one that says what the signer's
    /// status is: the chain the current process decided on, where that one has
    /// a past. What another says of the signer is not the current chain's.
    status_chain: Option<usize>,
    /// When a CA of the chain decided on was revoked.
    revoked_authority: Option<Instant>,
    /// What the value itself rests on. None where the failure may be in what
    /// has no object.
    of_value: OwnedVec<CryptoObject>,
    /// When the signer's own status is worth asking again, and the source
    /// that says so.
    retry: Option<(RevocationRetry, Object)>,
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

/// Every signature `source` is relied on by: its own, and the one on the
/// certificate of a delegated signer.
fn relied_crypto(
    source: &SignedSource<'_>,
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<OwnedVec<CryptoObject>, Error> {
    let mut found = crypto_of(catalogue.source(source.position), source.material, memory)?;
    if let Some(delegation) = source.delegation {
        let signer = catalogue.certificate(source.signer, memory)?;
        let (signer, _) = signer.expect("a certificate with a path is catalogued");
        found.try_extend_from_slice(&crypto_of(signer, delegation.material, memory)?)?;
    }
    Ok(found)
}

/// The limit a signer on a path of its own sets. Evidence by one on the chain
/// itself has those of the chain.
fn delegated(source: &SignedSource<'_>) -> Option<Horizon> {
    source
        .delegation
        .map(|delegation| Horizon::Through(delegation.until))
}

/// The statements about one member. One whose signer has no object cannot be
/// proven in the past, and a delta stands only with its complete CRL. One that
/// clears for some reasons only clears nothing by itself, and the process
/// takes each statement as a whole answer.
fn data(
    records: &[Record<'_>],
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<OwnedVec<PastStatement>, Error> {
    let crypto = |source: &SignedSource<'_>| {
        crypto_of(catalogue.source(source.position), source.material, memory)
    };
    let mut found = memory.vector();
    for record in records.iter().filter(|record| !record.is_partial) {
        let signer = record.source.signer;
        let Some((issuer, issuer_validity)) = catalogue.certificate(signer, memory)? else {
            continue;
        };
        let base = match &record.base {
            Some(base) => {
                let signer = catalogue.certificate(base.signer, memory)?;
                let Some((issuer, issuer_validity)) = signer else {
                    continue;
                };
                Some(BaseCrl {
                    object: catalogue.source(base.position),
                    issuer,
                    issuer_validity,
                    crypto: &[],
                    delegated: delegated(base),
                })
            }
            None => None,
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
                crypto: &[],
                delegated: delegated(&record.source),
            },
            crypto: crypto(&record.source)?,
            base_crypto: record.base.as_ref().map(crypto).transpose()?,
        })?;
    }
    Ok(found.into_owned())
}

fn members(
    records: &[MemberRecords<'_>],
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<OwnedVec<PastMember>, Error> {
    let mut found = memory.vector();
    for member in records {
        if let Some((object, _)) = catalogue.certificate(member.certificate, memory)? {
            found.try_push(PastMember {
                object,
                crypto: crypto_of(object, member.material, memory)?,
                data: data(&member.records, catalogue, memory)?,
            })?;
        }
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

/// The past validation inputs of the object `value`, which rests on
/// `materials`, signed by `target`, where the chain at `deciding` of `paths`
/// is what the current process decided on. Without materials no proof recovers
/// a failure of the constraints on algorithms.
pub(super) fn past(
    value: Object,
    materials: &[Material],
    target: &Certificate<'_>,
    paths: &PathFacts<'_>,
    deciding: Option<usize>,
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<Past, Error> {
    let own = validity(target);
    let current = deciding.and_then(|position| paths.chains.get(position));
    let mut chains = memory.vector();
    let mut status_chain = None;
    for (position, chain) in paths.chains.iter().enumerate() {
        let Some(history) = &chain.history else {
            continue;
        };
        if deciding == Some(position) {
            status_chain = Some(chains.len());
        }
        let mut relied = memory.vector();
        for source in &chain.relied {
            relied.try_extend_from_slice(&relied_crypto(source, catalogue, memory)?)?;
        }
        chains.try_push(PastChain {
            relied: relied.into_owned(),
            // A chain that held while its members were valid is a candidate
            // whatever the validation time says of it (§5.6.2.1).
            chain: Chain::Valid,
            anchor: chain.route.anchor,
            validity: history.validity,
            members: members(&history.members, catalogue, memory)?,
        })?;
    }
    let mut of_value = memory.vector();
    for material in materials {
        of_value.try_push(CryptoObject {
            object: value,
            material: *material,
        })?;
    }
    Ok(Past {
        of_value: of_value.into_owned(),
        value,
        validity: own,
        chains: chains.into_owned(),
        status_chain,
        revoked_authority: current.and_then(revoked_authority),
        // §5.6.2.4.4 steps 3 and 5 recover a suspension or staleness of the
        // target certificate only, not of an authority.
        retry: current
            .and_then(|chain| chain.retry)
            .filter(|retry| retry.of_signer)
            .map(|retry| (retry.when, catalogue.source(retry.source))),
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

/// The statements about each member of each chain.
type Statements<'m> = OwnedVec<OwnedVec<OwnedVec<RevocationData<'m>>>>;
type Members<'m> = OwnedVec<OwnedVec<Member<'m>>>;

impl LongTerm<'_> {
    fn statements<'m>(&self, past: &'m Past) -> Result<Statements<'m>, Error> {
        let mut chains = self.memory.vector();
        for chain in &past.chains {
            let mut members = self.memory.vector();
            for member in &chain.members {
                let mut statements = self.memory.vector();
                for statement in &member.data {
                    statements.try_push(statement.view())?;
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
        statements: &'m Statements<'m>,
    ) -> Result<Members<'m>, Error> {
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

    fn candidates<'m>(
        &self,
        past: &Past,
        members: &'m Members<'m>,
    ) -> Result<OwnedVec<Candidate<'m>>, Error> {
        let mut candidates = self.memory.vector();
        for (chain, members) in past.chains.iter().zip(members) {
            let anchor = &self.anchors[chain.anchor];
            candidates.try_push(Candidate {
                chain: chain.chain,
                recognized: anchor.recognized_in_past,
                anchor_sunset: anchor.sunset,
                validity: chain.validity,
                members,
            })?;
        }
        Ok(candidates.into_owned())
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

    fn signature<'m>(
        &self,
        past: &'m Past,
        statements: &'m Statements<'m>,
        candidates: &'m [Candidate<'m>],
        affected: &'m [CryptoObject],
    ) -> Signature<'m> {
        // Those about the signer itself.
        let own = past
            .status_chain
            .and_then(|chain| statements.get(chain))
            .and_then(|members| members.last())
            .map_or(&[][..], |own| own);
        let retry = match past.retry {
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
        Signature {
            value: past.value,
            validity: past.validity,
            candidates,
            model: self.model,
            revoked_ca_at: past.revoked_authority,
            revocations: own,
            affected_crypto: affected,
            retry,
        }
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
            pasts.try_push(match past {
                Some(past) => Some((past, self.statements(past)?)),
                None => None,
            })?;
        }
        let mut members = memory.vector();
        for past in &pasts {
            members.try_push(match past {
                Some((past, statements)) => Some(self.members(past, statements)?),
                None => None,
            })?;
        }
        let mut candidates = memory.vector();
        for (past, members) in pasts.iter().zip(&members) {
            candidates.try_push(match past.as_ref().zip(members.as_ref()) {
                Some(((past, _), members)) => {
                    Some((self.candidates(past, members)?, self.affected(past)?))
                }
                None => None,
            })?;
        }
        let signature = |index: usize| {
            let (past, statements) = pasts[index].as_ref()?;
            let (candidates, affected) = candidates[index].as_ref()?;
            Some(self.signature(past, statements, candidates, affected))
        };
        let mut timestamps = memory.vector();
        for (index, token) in tokens.iter().enumerate() {
            timestamps.try_push(Timestamp {
                object: Catalogue::token(token.ordinal),
                generated: token.generated,
                not_before: token.not_before,
                imprint: token.imprint,
                current: token.current,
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
