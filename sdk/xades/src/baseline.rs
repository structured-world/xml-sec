//! The structural baseline level of a decided signature.

use core::fmt::Debug;

use signature_sdk_contracts::ades::{Baseline, Diagnostic, Level, SignatureParts, Stamped};
use signature_sdk_contracts::memory::{MemoryError, Work};
use signature_sdk_contracts::{Error, Operation};
use xml_sec::document::NodeIdentity;
use xml_sec::xmldsig::VerifiedSession;
use xml_sec_xades::{
    DecidedPath, Inputs, Outcome, PathFailure, Requirements, validate_on_decided_paths,
};

use crate::validate::stopped;

/// The levels from the highest to the lowest.
const LEVELS: [(Level, Requirements); 4] = [
    (Level::Lta, Requirements::Archival),
    (Level::Lt, Requirements::LongTerm),
    (Level::T, Requirements::Timestamped),
    (Level::B, Requirements::Basic),
];

/// What one level came to.
enum Step {
    Met,
    /// Not met, so a lower one is asked for.
    Lower(Option<Diagnostic>),
    /// The same for every level.
    Settled(Baseline),
}

/// The highest level `signature` meets on `paths`, with the finding that kept
/// it from the next one.
///
/// A level above what the timestamps of `parts` allow is not asked for.
pub(crate) fn of<W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    parts: &SignatureParts,
    (inputs, paths): (&Inputs<'_>, &[DecidedPath<'_>]),
    operation: &Operation<'_, W>,
) -> Result<(Baseline, Option<Diagnostic>), Error> {
    let highest = highest(parts);
    let mut finding = None;
    for (level, requirements) in LEVELS {
        if level > highest {
            continue;
        }
        operation.checkpoint()?;
        let inputs = Inputs {
            requirements,
            ..*inputs
        };
        match step(session, signature, &inputs, paths)? {
            Step::Met => return Ok((Baseline::Achieved(level), finding)),
            Step::Settled(baseline) => return Ok((baseline, finding)),
            Step::Lower(reason) => finding = reason,
        }
    }
    Ok((Baseline::NotAchieved, finding))
}

/// The highest level a signature with these timestamps can have.
fn highest(parts: &SignatureParts) -> Level {
    let has = |stamped| parts.timestamps.iter().any(|each| each.stamped == stamped);
    if has(Stamped::Archive) {
        Level::Lta
    } else if has(Stamped::Signature) {
        Level::Lt
    } else {
        Level::B
    }
}

fn step<W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    inputs: &Inputs<'_>,
    paths: &[DecidedPath<'_>],
) -> Result<Step, Error> {
    let work = session.execution();
    let because = |finding: &dyn Debug| -> Result<Step, MemoryError> {
        let text = Diagnostic::text(format_args!("{finding:?}"), work)?;
        Ok(Step::Lower(Some(Diagnostic::Baseline(text))))
    };
    let outcome = validate_on_decided_paths(session, signature, inputs, paths, |level| {
        level.all_requirements_met()
    });
    Ok(match outcome {
        Ok(Outcome::Assessed(true)) => Step::Met,
        Ok(Outcome::Assessed(false)) => because(&format_args!(
            "a requirement of the {:?} level is not met",
            inputs.requirements
        ))?,
        Ok(
            Outcome::Path {
                failure: PathFailure::NotValidated,
                ..
            }
            | Outcome::CounterKey { .. },
        ) => Step::Settled(Baseline::Undetermined),
        Ok(Outcome::Syntax { .. }) => Step::Settled(Baseline::NotApplicable),
        Ok(finding) => because(&finding)?,
        Err(error) if error.is_document_fault() => because(&format_args!("{error}"))?,
        Err(error) => return Err(stopped(error)),
    })
}
