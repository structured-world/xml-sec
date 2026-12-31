//! The inputs of the long-term validation process (EN 319 102-1 V1.4.1
//! §5.6.3) for one signature. The shared process decides.

use super::TrustedAnchor;
use super::catalogue::{Catalogue, sort};
use super::chains::{ChainFacts, MemberRecords, PathFacts, Record, validity};
use crate::Error;
use structured_asn1::memory::{Memory, OwnedVec};
use structured_ltv::pki::status::Status;
use structured_ltv::validation::long_term::{
    self, BaseCrl, Candidate, Covered, Decision, Inputs, Member, Object, Report, RetryCause,
    Revocation, RevocationCheck, RevocationData, Signature, Timestamp, Validity, ValidityModel,
};
use structured_ltv::validation::{Chain, Facts, Hash, Requirements, RevocationRetry};
use structured_pkix::Certificate;
use structured_pkix::temporal::Instant;

#[cfg(test)]
mod tests;

/// One historical chain with its members' status data, issuer to target.
struct PastChain {
    chain: Chain,
    anchor: usize,
    validity: Validity,
    members: OwnedVec<(Object, OwnedVec<RevocationData<'static>>)>,
}

/// The past signature validation inputs of one signed object (§5.6.2.4).
pub(super) struct Past {
    value: Object,
    validity: Validity,
    chains: OwnedVec<PastChain>,
    /// When a CA of a chain was revoked, where the current process found one.
    revoked_authority: Option<Instant>,
    retry: Option<(RevocationRetry, Object)>,
}

impl Past {
    /// The signer's own status data, as its first chain reads it.
    fn own(&self) -> &[RevocationData<'static>] {
        self.chains
            .first()
            .and_then(|chain| chain.members.last())
            .map_or(&[], |(_, data)| data)
    }
}

/// The statements about one member. One whose signer has no object cannot be
/// proven in the past, and a delta stands only with its complete CRL.
fn data(
    records: &[Record<'_>],
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<OwnedVec<RevocationData<'static>>, Error> {
    let mut found = memory.vector();
    for record in records {
        let Some((issuer, issuer_validity)) = catalogue.certificate(record.signer, memory)? else {
            continue;
        };
        let base = match record.base {
            Some((source, signer)) => {
                let Some((issuer, issuer_validity)) = catalogue.certificate(signer, memory)? else {
                    continue;
                };
                Some(BaseCrl {
                    object: catalogue.source(source),
                    issuer,
                    issuer_validity,
                    crypto: &[],
                    delegated: None,
                })
            }
            None => None,
        };
        found.try_push(RevocationData {
            object: catalogue.source(record.source),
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
            delegated: None,
        })?;
    }
    Ok(found.into_owned())
}

fn members(
    records: &[MemberRecords<'_>],
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<OwnedVec<(Object, OwnedVec<RevocationData<'static>>)>, Error> {
    let mut found = memory.vector();
    for member in records {
        if let Some((object, _)) = catalogue.certificate(member.certificate, memory)? {
            found.try_push((object, data(&member.records, catalogue, memory)?))?;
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

/// The past validation inputs of the object `value` signed by `target`.
pub(super) fn past(
    value: Object,
    target: &Certificate<'_>,
    paths: &PathFacts<'_>,
    model: ValidityModel,
    catalogue: &Catalogue<'_>,
    memory: &Memory,
) -> Result<Past, Error> {
    let own = validity(target);
    let mut chains = memory.vector();
    for chain in &paths.chains {
        let Some(history) = &chain.history else {
            continue;
        };
        chains.try_push(PastChain {
            // A chain that held while its members were valid is a candidate
            // whatever the validation time says of it (§5.6.2.1).
            chain: Chain::Valid,
            anchor: chain.route.anchor,
            validity: match model {
                ValidityModel::Shell => history.validity,
                ValidityModel::Chain => own,
            },
            members: members(&history.members, catalogue, memory)?,
        })?;
    }
    Ok(Past {
        value,
        validity: own,
        chains: chains.into_owned(),
        revoked_authority: paths.chains.iter().find_map(revoked_authority),
        retry: paths
            .chains
            .iter()
            .find_map(|chain| chain.retry)
            .map(|(retry, source)| (retry, catalogue.source(source))),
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

type Members<'m> = OwnedVec<OwnedVec<Member<'m>>>;

impl LongTerm<'_> {
    fn members<'m>(&self, past: &'m Past) -> Result<Members<'m>, Error> {
        let mut chains = self.memory.vector();
        for chain in &past.chains {
            let mut members = self.memory.vector();
            for (object, data) in &chain.members {
                members.try_push(Member {
                    object: *object,
                    crypto: &[],
                    revocations: RevocationCheck::Required(data),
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

    fn signature<'m>(&self, past: &'m Past, candidates: &'m [Candidate<'m>]) -> Signature<'m> {
        let retry = match past.retry {
            Some((RevocationRetry::Suspension { retry_at, .. }, _)) => {
                RetryCause::Suspension { retry_at }
            }
            Some((RevocationRetry::Freshness { retry_at, .. }, source)) => past
                .own()
                .iter()
                .find(|record| record.object == source)
                .map_or(RetryCause::Other, |record| RetryCause::Freshness {
                    record,
                    retry_at,
                }),
            None => RetryCause::Other,
        };
        Signature {
            value: past.value,
            validity: past.validity,
            candidates,
            model: self.model,
            revoked_ca_at: past.revoked_authority,
            revocations: past.own(),
            affected_crypto: &[],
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
                Some(past) => Some((past, self.members(past)?)),
                None => None,
            })?;
        }
        let mut candidates = memory.vector();
        for past in &pasts {
            candidates.try_push(match past {
                Some((past, members)) => Some((*past, self.candidates(past, members)?)),
                None => None,
            })?;
        }
        let signature = |index: usize| {
            candidates[index]
                .as_ref()
                .map(|(past, candidates)| self.signature(past, candidates))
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
