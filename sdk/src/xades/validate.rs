//! One validation: one verified session, one decision for each signature.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use structured_asn1::OwnedOid;
use structured_asn1::memory::{MemoryError, MemoryReservation, OwnedVec, Work};
use structured_cms::timestamp::{Accuracy, PolicyAccuracy};
use structured_ltv::validation::Requirements as Needs;
use xml_sec::XmlDocument;
use xml_sec::document::NodeIdentity;
use xml_sec::error::account_refusal;
use xml_sec::policy::VerificationPolicy;
use xml_sec::xmldsig::{
    DefaultKeyResolver, DsigError, DsigStatus, FailureReason, KeyResolverConfig,
    VerificationRequest, VerifiedSession, VerifyContext, uri::LazyExternalResources,
    with_verified_request,
};
use xml_sec_xades::{
    AuthorityAccuracy, Conditions, ConfiguredResponder, DecidedPath, Inputs, Requirements,
    TrustedAnchor, ValidationError, decide,
};

use super::signature::{self, Accepted, Judged};
use super::{XADES, Xades, baseline, coverage};
use crate::format::{Operation, Request};
use crate::temporal::{Instant, LeapTable};
use crate::{Detached, Error, Report, SignatureReport, Trust};

/// The error of an operation that `error` stopped.
pub(crate) fn incomplete(error: DsigError) -> Error {
    if let Some(refusal) = account_refusal(&error) {
        return Error::Resource(refusal);
    }
    match error {
        DsigError::Document(cause) => Error::Unreadable {
            format: XADES,
            cause: Box::new(cause),
        },
        cause => Error::Incomplete {
            format: XADES,
            cause: Box::new(cause),
        },
    }
}

/// The error of an operation whose `XAdES` part `error` stopped.
pub(crate) fn stopped(error: ValidationError) -> Error {
    match error.account_refusal() {
        Some(refusal) => Error::Resource(refusal),
        None => Error::Incomplete {
            format: XADES,
            cause: Box::new(error),
        },
    }
}

/// The trust of the validator in the form the validation reads.
struct Trusted<'c> {
    now: Instant,
    utc: LeapTable<'c>,
    anchors: Vec<TrustedAnchor<'c>>,
    accuracies: Vec<AuthorityAccuracy<'c>>,
    responders: Vec<ConfiguredResponder<'c>>,
}

impl<'c> Trusted<'c> {
    /// `policies` are those of the timestamp authorities, in their order.
    fn read(trust: &'c Trust, policies: &'c [OwnedOid], at: i64) -> Result<Self, Error> {
        let accuracies = trust.timestamp_authorities.iter().zip(policies);
        let accuracies = accuracies.map(|(authority, policy)| {
            let accuracy = Accuracy::new(authority.seconds, authority.millis, authority.micros);
            Ok(AuthorityAccuracy {
                authority: &authority.certificate,
                stated: PolicyAccuracy::new(policy.as_oid(), accuracy).map_err(|_| {
                    Error::Invalid("a timestamp authority's accuracy is out of range")
                })?,
            })
        });
        Ok(Self {
            now: Instant::new(at, 0)
                .ok_or(Error::Invalid("the time of the validation is out of range"))?,
            utc: trust.utc.table()?,
            anchors: trust
                .anchors
                .iter()
                .map(|anchor| TrustedAnchor {
                    certificate: &anchor.certificate,
                    recognition: anchor.recognition,
                    recognized_in_past: anchor.recognized_in_past,
                    sunset: anchor.sunset,
                })
                .collect(),
            accuracies: accuracies.collect::<Result<_, Error>>()?,
            responders: trust
                .responders
                .iter()
                .map(|responder| ConfiguredResponder {
                    responder: &responder.certificate,
                    issuer: &responder.issuer,
                })
                .collect(),
        })
    }
}

/// The policies of the timestamp authorities of `trust`.
fn policies<W: Work>(trust: &Trust, work: &W) -> Result<Vec<OwnedOid>, Error> {
    let authorities = &trust.timestamp_authorities;
    let mut policies = Vec::with_capacity(authorities.len());
    for authority in authorities {
        let policy = OwnedOid::parse_in(&authority.policy, work);
        policies.push(policy.map_err(|error| match account_refusal(&error) {
            Some(refusal) => Error::Resource(refusal),
            None => Error::Invalid("a timestamp authority's policy is no object identifier"),
        })?);
    }
    Ok(policies)
}

/// Copies of `certificates` for the key resolver, which owns what it searches,
/// and what the account holds for them. The account pays before any is made.
fn searched<'c, W: Work>(
    certificates: impl Iterator<Item = &'c [u8]> + Clone,
    work: &W,
) -> Result<(Vec<Vec<u8>>, MemoryReservation), MemoryError> {
    let bytes = certificates
        .clone()
        .try_fold(0_usize, |sum, each| {
            sum.checked_add(each.len())?
                .checked_add(size_of::<Vec<u8>>())
        })
        .ok_or(MemoryError::CapacityOverflow)?;
    let held = work.memory().reserve(bytes)?;
    Ok((certificates.map(<[u8]>::to_vec).collect(), held))
}

/// Validate every signature of `document`.
pub(crate) fn document<W: Work>(
    format: &Xades,
    document: &XmlDocument,
    trust: &Trust,
    request: &Request<'_>,
    operation: &Operation<'_, W>,
) -> Result<Report, Error> {
    let policies = policies(trust, operation.work())?;
    let trusted = Trusted::read(trust, &policies, request.at)?;
    let policy = policy_at(&format.policy, trusted.now);
    let listing = VerifyContext::new().shared_policy(Arc::clone(&policy));
    if listing
        .signature_identities(document)
        .map_err(incomplete)?
        .is_empty()
    {
        let none = operation.work().memory().vector();
        return Ok(Report::new(XADES, none));
    }
    let resources = detached(request.detached)?;
    // A `KeyInfo` may name the signer's certificate without carrying it.
    let anchors = trusted.anchors.iter().map(|anchor| anchor.certificate);
    let evidence = request.evidence.certificates.iter().copied();
    let (lookup_certs, _held) = searched(evidence.chain(anchors), operation.work())?;
    let resolver = DefaultKeyResolver::new(KeyResolverConfig {
        lookup_certs,
        ..KeyResolverConfig::default()
    });
    let verification = VerifyContext::new()
        .shared_policy(policy)
        .provider(&*format.provider)
        .key_resolver(&resolver)
        .lazy_external_resources(&resources);
    operation.checkpoint()?;
    with_verified_request(
        document,
        &verification,
        &VerificationRequest::default(),
        operation.work(),
        |session| {
            let validation = Validation {
                format,
                request,
                trusted: &trusted,
                operation,
            };
            Ok(match validation.signatures(&session) {
                Ok(report) => Ok(report),
                Err(Stop::Operation(error)) => Err(error),
                Err(Stop::Signature(position)) => Err(own_failure(session, position)),
            })
        },
    )
    .map_err(incomplete)?
}

/// `policy` at `now`, which only a policy with an authorized period of its own
/// depends on.
fn policy_at(policy: &Arc<VerificationPolicy>, now: Instant) -> Arc<VerificationPolicy> {
    let mut policy = Arc::clone(policy);
    if policy.validity.is_some() {
        Arc::make_mut(&mut policy).key_trust.verification_time = Some(now);
    }
    policy
}

/// The detached `objects` by name, read where the caller has them.
fn detached<'r>(objects: &[Detached<'r>]) -> Result<LazyExternalResources<'r>, Error> {
    let named = objects.iter().map(|each| (each.name.into(), each.bytes));
    let resources = LazyExternalResources::held(named);
    if resources.len() != objects.len() {
        return Err(Error::Invalid("two detached objects have the same name"));
    }
    Ok(resources)
}

/// Why there is no report.
enum Stop {
    Operation(Error),
    /// The signature at this position failed for a reason that says nothing
    /// about it. The session holds the cause.
    Signature(usize),
}

impl<E: Into<Error>> From<E> for Stop {
    fn from(error: E) -> Self {
        Self::Operation(error.into())
    }
}

/// The error of the signature at `position`, taken out of its session.
fn own_failure<W: Work>(session: VerifiedSession<'_, '_, '_, W>, position: usize) -> Error {
    let signatures = session.into_evidence().into_signatures();
    match signatures.into_iter().nth(position) {
        Some(entry) => match entry.into_result() {
            Err(error) => incomplete(error),
            Ok(_) => Error::Invalid("the signature did not fail"),
        },
        None => Error::Invalid("the signature is not of this session"),
    }
}

/// Everything the decisions on one document share.
struct Validation<'v, 'o, W: Work> {
    format: &'v Xades,
    request: &'v Request<'v>,
    trusted: &'v Trusted<'v>,
    operation: &'v Operation<'o, W>,
}

impl<W: Work> Validation<'_, '_, W> {
    fn signatures(&self, session: &VerifiedSession<'_, '_, '_, W>) -> Result<Report, Stop> {
        let memory = session.execution().memory();
        let mut judged = memory.vector();
        for (position, entry) in session.evidence().signatures().iter().enumerate() {
            self.operation.checkpoint()?;
            judged.try_push(match entry.result() {
                Ok(result) => self.decide(session, entry.identity(), result.status)?,
                Err(error) => match signature::refused(session, entry.identity(), error)? {
                    Some(judged) => judged,
                    None => return Err(Stop::Signature(position)),
                },
            })?;
        }
        self.baselines(session, &mut judged)?;
        let mut signatures = memory.vector();
        // Moved out in order, so no part is copied again.
        while let Some(each) = judged.pop() {
            signatures.try_push(SignatureReport::from(each.parts))?;
        }
        signatures.reverse();
        Ok(Report::new(XADES, signatures))
    }

    fn decide(
        &self,
        session: &VerifiedSession<'_, '_, '_, W>,
        signature: NodeIdentity,
        status: DsigStatus,
    ) -> Result<Judged, Error> {
        let trusted = self.trusted;
        let evidence = &self.request.evidence;
        let constraints = &self.format.constraints;
        let id = signature::id(session, signature)?;
        let covered = match status {
            // Whoever wrote its references, no signer is shown to have.
            DsigStatus::Invalid(FailureReason::SignatureMismatch | FailureReason::KeyNotFound) => {
                session.execution().memory().vector()
            }
            _ => coverage::of(session, signature)?,
        };
        self.format
            .algorithms
            .with(|crypto| {
                let conditions = Conditions {
                    requirements: Needs {
                        crypto,
                        elements: constraints.required_elements,
                        timestamp_delay: constraints.max_timestamp_delay,
                    },
                    reference_hashes: self.format.algorithms.reference_hashes(),
                    max_freshness_seconds: constraints.max_revocation_age_seconds,
                    now: trusted.now,
                    utc: &trusted.utc,
                    anchors: &trusted.anchors,
                    certificates: evidence.certificates,
                    accuracies: &trusted.accuracies,
                    responders: &trusted.responders,
                    crls: evidence.crls,
                    responses: evidence.ocsp_responses,
                };
                let memory = session.execution().memory();
                decide(session, signature, &conditions, |found| {
                    signature::decided(signature, id, covered, found, memory)
                })
            })
            .map_err(stopped)?
            .map_err(Error::Resource)
    }

    /// Set the baseline level of every signature that has a path. A level
    /// reads the paths of its countersignatures too, so all are decided first.
    fn baselines(
        &self,
        session: &VerifiedSession<'_, '_, '_, W>,
        judged: &mut OwnedVec<Judged>,
    ) -> Result<(), Error> {
        let memory = session.execution().memory();
        let trusted = self.trusted;
        let evidence = &self.request.evidence;
        let mut anchors = memory.vector();
        for anchor in &trusted.anchors {
            anchors.try_push(anchor.certificate)?;
        }
        let mut found = memory.vector();
        {
            let mut chains = memory.vector();
            for each in judged.iter() {
                let Some(accepted) = each.accepted else {
                    continue;
                };
                let mut certificates = memory.vector();
                for certificate in &each.parts.chains[accepted.chain].certificates {
                    certificates.try_push(&**certificate)?;
                }
                chains.try_push((accepted, certificates))?;
            }
            let mut paths = memory.vector();
            for (accepted, certificates) in &chains {
                let Accepted {
                    signature,
                    checked_at,
                    ..
                } = *accepted;
                paths.try_push(DecidedPath {
                    signature,
                    certificates,
                    checked_at,
                    validated_at: trusted.now,
                })?;
            }
            let inputs = Inputs {
                requirements: Requirements::Basic,
                anchors: &anchors,
                certificates: evidence.certificates,
                utc: &trusted.utc,
                accuracies: &trusted.accuracies,
                responders: &trusted.responders,
                crls: evidence.crls,
                responses: evidence.ocsp_responses,
            };
            for (position, each) in judged.iter().enumerate() {
                if each.accepted.is_none() {
                    continue;
                }
                let level = baseline::of(
                    session,
                    each.signature,
                    &each.parts,
                    (&inputs, &paths),
                    self.operation,
                )?;
                found.try_push((position, level))?;
            }
        }
        for (position, (level, finding)) in found {
            let parts = &mut judged[position].parts;
            parts.baseline = level;
            if let Some(finding) = finding {
                parts.diagnostics.try_push(finding)?;
            }
        }
        Ok(())
    }
}
