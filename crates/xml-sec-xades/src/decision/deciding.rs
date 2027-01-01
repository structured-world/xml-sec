//! The chain a validation decides on (EN 319 102-1 V1.4.1 §5.2.6.4).
//!
//! The shared process takes one status of the signer for all the paths it is
//! given, while each chain has its own: step 4 checks the signer's revocation
//! within the validation of one prospective chain, by the sources that chain
//! authorizes. So it judges each chain alone, with that chain's status, and
//! what is decided afterwards rests on the one chosen here.

use super::chains::PathFacts;
use core::slice;
use structured_asn1::memory::{Memory, MemoryError};
use structured_ltv::pki::status::{ExpiryEvidence, Status};
use structured_ltv::validation::{
    Basis, Changes, Constraints, Context, Custom, Elements, Facts, Format, Order, Outcome, Path,
    Requirements, Signer, SubIndication, Time, Value, validate,
};
use structured_pkix::temporal::Instant;

/// The chain decided on, with the signer's status as it reads it.
pub(super) struct Deciding<'p> {
    /// Its position among the chains, unless there is none.
    pub(super) position: Option<usize>,
    /// That chain alone.
    pub(super) paths: &'p [Path<'p>],
    pub(super) signer: Signer,
}

impl Deciding<'_> {
    /// `outcome`, reached over [`Self::paths`], with the chain it names at its
    /// position among all.
    pub(super) fn placed(&self, mut outcome: Outcome) -> Outcome {
        let Some(position) = self.position else {
            return outcome;
        };
        outcome.path = outcome.path.map(|_| position);
        if let Some(
            Basis::Path(path)
            | Basis::Authority { path, .. }
            | Basis::PathMaterial { path, .. }
            | Basis::RevocationIssuer { path, .. },
        ) = &mut outcome.basis
        {
            *path = position;
        }
        outcome
    }
}

impl PathFacts<'_> {
    fn signer(&self, position: Option<usize>) -> Signer {
        let (revocation, expiry_evidence) = position.map_or(
            (Status::NoEvidence, ExpiryEvidence::Unestablished),
            |position| {
                let chain = &self.chains[position];
                (chain.signer_status, chain.expiry_evidence)
            },
        );
        Signer {
            not_before: self.validity.not_before,
            not_after: self.validity.not_after,
            revocation,
            expiry_evidence,
        }
    }

    /// The first chain that ends the search at `now`, or the last one where
    /// none does (step 2(a)). `views` are these chains as the process reads
    /// them.
    pub(super) fn deciding<'p>(
        &self,
        views: &'p [Path<'p>],
        crypto: Constraints<'_>,
        now: Instant,
        memory: &Memory,
    ) -> Result<Deciding<'p>, MemoryError> {
        let mut position = views.len().checked_sub(1);
        // A single chain is decided on whatever is found of it.
        if views.len() > 1 {
            for (candidate, view) in views.iter().enumerate() {
                let signer = self.signer(Some(candidate));
                if ends_search(&judged(view, signer, crypto, now, memory)?) {
                    position = Some(candidate);
                    break;
                }
            }
        }
        Ok(Deciding {
            position,
            paths: position.map_or(&[], |position| slice::from_ref(&views[position])),
            signer: self.signer(position),
        })
    }
}

/// The certificate validation of `signer` over `path` alone: every other fact
/// is one that finds nothing.
fn judged(
    path: &Path<'_>,
    signer: Signer,
    crypto: Constraints<'_>,
    now: Instant,
    memory: &Memory,
) -> Result<Outcome, MemoryError> {
    let facts = Facts {
        format: Format::Conformant,
        context: Context::Ready,
        signer: Some(signer),
        references: &[],
        value: Value::Verified,
        materials: &[],
        signed_attribute_materials: &[],
        elements: Elements::NONE,
        time: Time {
            after: None,
            before: None,
        },
        content_timestamp: None,
        paths: slice::from_ref(path),
        truncated: false,
        order: Order::Coherent,
        signature_timestamp: false,
        signature_timestamps: &[],
        claimed_signing_time: None,
        utc: None,
        changes: Changes::NotApplicable,
        now,
    };
    let requirements = Requirements {
        crypto,
        elements: Elements::NONE,
        timestamp_delay: None,
    };
    validate(&facts, &requirements, memory)
}

/// Whether a chain with this outcome is returned, rather than the next one
/// tried.
fn ends_search(outcome: &Outcome) -> bool {
    match outcome.basis {
        // Steps 3, 4(a), 4(d), 4(e), 5 and 6.
        Some(Basis::Path(_) | Basis::Authority { .. } | Basis::PathMaterial { .. }) => false,
        // Steps 4(b) and 4(c) return a chain on which the signer is revoked or
        // on hold. One that leaves its status open failed for another reason,
        // which is step 4(e).
        Some(Basis::SignerRevocation) => !matches!(
            outcome.sub,
            Some(SubIndication::Custom(
                Custom::RevocationUnknown
                    | Custom::RevocationReasonsUncovered
                    | Custom::RevocationConflict
                    | Custom::RevocationHeldOrRevoked
                    | Custom::TimeUncertain
            ))
        ),
        // It passed, or steps 7 and 8 return it.
        _ => true,
    }
}
