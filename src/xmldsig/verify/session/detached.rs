//! Detached Reference payloads completed after the signature verified.
//!
//! Verification leaves an external Reference without caller bytes
//! `ReferenceUnavailable`. The caller then streams the payload it paired with
//! that Reference, or attests a digest it computed, through the same session:
//! the selected provider, the immutable policy and the remaining budgets of the
//! original operation decide the result. Nothing here performs I/O.

use super::super::{
    DigestAlgorithm, DsigError, DsigStatus, ExternalPayload, FailureReason, ReferenceSet,
    SignatureVerificationPipelineError, Transform, VerifiedSession,
};
use crate::NodeIdentity;
use crate::xmldsig::base64_stream::Base64Stream;
use alloc::{boxed::Box, vec::Vec};
use structured_asn1::memory::{MemoryError, OwnedText, OwnedVec, Work};

/// How detached completion treats a failed Reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DetachedCompletion {
    /// Every Reference gets its own result, as in verification.
    Complete,
    /// Stop at the first failure: no payload is requested for a Signature whose
    /// core validation already failed, and the first failed detached Reference
    /// leaves every remaining pending Reference `NotProcessed`.
    FailFast,
}

/// The bytes a pending detached Reference digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DetachedChain {
    /// No transforms: the payload octets.
    Octets,
    /// A single Base64 transform: the decoded payload (RFC 2045 §6.8 alphabet).
    Base64,
}

/// A detached Reference of an authenticated Signature awaiting its payload.
#[derive(Debug)]
pub struct PendingDetached<W: Work> {
    signature: NodeIdentity,
    reference: NodeIdentity,
    reference_set: ReferenceSet,
    reference_index: usize,
    uri: OwnedText<W>,
    digest_algorithm: DigestAlgorithm,
    chain: DetachedChain,
}

impl<W: Work> PendingDetached<W> {
    /// The Signature that authenticated this Reference.
    #[must_use]
    pub const fn signature(&self) -> NodeIdentity {
        self.signature
    }
    /// The original Reference element.
    #[must_use]
    pub const fn reference(&self) -> NodeIdentity {
        self.reference
    }
    /// Whether the Reference belongs to `SignedInfo` or a Manifest.
    #[must_use]
    pub const fn reference_set(&self) -> ReferenceSet {
        self.reference_set
    }
    /// Zero-based index within its reference set.
    #[must_use]
    pub const fn reference_index(&self) -> usize {
        self.reference_index
    }
    /// The URI resolved against its XML Base (XML Base Second Edition §4.2),
    /// as the signer wrote it; pairing a payload with it is the caller's choice.
    #[must_use]
    pub fn uri(&self) -> &str {
        self.uri.as_str()
    }
    /// The declared `DigestMethod`.
    #[must_use]
    pub const fn digest_algorithm(&self) -> DigestAlgorithm {
        self.digest_algorithm
    }
    /// What the digest covers.
    #[must_use]
    pub const fn chain(&self) -> DetachedChain {
        self.chain
    }
}

/// One pending Reference, located in the session evidence; its expected
/// digest is charged to the session's account while it is held.
struct Target<W: Work> {
    signature: usize,
    set: ReferenceSet,
    ordinal: usize,
    reference: NodeIdentity,
    reference_index: usize,
    algorithm: DigestAlgorithm,
    expected: OwnedVec<u8, W>,
    chain: DetachedChain,
}

/// The slot of a digest state the provider has not begun yet. Zero-sized, so
/// its box allocates nothing; it is replaced before any byte is fed.
struct Unstarted;

impl crate::provider::DigestState for Unstarted {
    fn update(&mut self, _data: &[u8]) -> Result<(), crate::provider::ProviderError> {
        Err(unstarted())
    }

    fn finalize(
        &mut self,
        _output: &mut [u8; crate::xmldsig::MAX_DIGEST_OUTPUT],
    ) -> Result<usize, crate::provider::ProviderError> {
        Err(unstarted())
    }
}

/// A slot whose state never began supports no digest work.
fn unstarted() -> crate::provider::ProviderError {
    crate::provider::ProviderError::Unsupported {
        operation: crate::provider::ProviderOperation::Digest,
        algorithm: None,
    }
}

/// One digest state per distinct (algorithm, chain): equal identities share it.
struct StreamState<'p> {
    algorithm: DigestAlgorithm,
    chain: DetachedChain,
    state: Box<dyn crate::provider::DigestState + 'p>,
}

/// A detached payload being streamed into one session. Feed every chunk once
/// with [`Self::update`], then [`Self::finish`]. A refusal is sticky: the
/// payload yields no result and its References stay unavailable. What it
/// holds is charged to the session's account until it is finished or dropped.
pub struct DetachedPayload<'s, 'view, 'scope, 'inputs, W: Work> {
    session: &'s mut VerifiedSession<'view, 'scope, 'inputs, W>,
    targets: OwnedVec<Target<W>, W>,
    states: OwnedVec<StreamState<'scope>, W>,
    // A separate SHA-256 pass only when no Reference already digests the raw
    // payload with SHA-256; that digest is the fingerprint itself.
    fingerprint: Option<sha2::Sha256>,
    base64: Option<Base64Stream>,
    streamed: usize,
    // Bytes the Base64 chain decoded, which its digests hash.
    decoded: usize,
    completion: DetachedCompletion,
    refused: bool,
}

impl<'view, 'scope, 'inputs, W: Work> VerifiedSession<'view, 'scope, 'inputs, W> {
    /// Detached References still waiting for caller bytes, in document order
    /// of their Signatures. Only an authenticated Signature has any; with
    /// [`DetachedCompletion::FailFast`] a Signature whose core validation
    /// already failed offers none.
    ///
    /// # Errors
    /// Returns refused work or storage, or a failure re-reading an original
    /// Reference under the operation's budgets.
    pub fn pending_detached(
        &self,
        completion: DetachedCompletion,
    ) -> Result<OwnedVec<PendingDetached<W>, W>, DsigError> {
        let mut pending = self.work.vector();
        for target in self.detached_targets(completion)? {
            let node = self.view.resolve_node(target.reference)?;
            let uri = node.attribute("URI").ok_or(DsigError::InvalidRequest {
                reason: "pending detached Reference has no URI",
            })?;
            let resolved = crate::c14n::xml_base::resolve_uri_from_node_in(
                node,
                uri,
                None,
                self.budgets.transforms.xml_base_resolution(),
                &crate::c14n::scratch::Accounted(self.work),
            )
            .map_err(super::super::super::uri::map_xml_base_execution_error)
            .map_err(|error| {
                DsigError::Reference(super::ReferenceProcessingError::UriDereference(error))
            })?;
            pending.try_push(PendingDetached {
                signature: self.evidence.signatures()[target.signature].identity,
                reference: target.reference,
                reference_set: target.set,
                reference_index: target.reference_index,
                uri: resolved,
                digest_algorithm: target.algorithm,
                chain: target.chain,
            })?;
        }
        Ok(pending)
    }

    /// Start streaming one payload into the pending References the caller
    /// paired with it. Equal digest methods share one state, so one pass
    /// serves every listed Reference.
    ///
    /// # Errors
    /// Returns an invalid request for an empty, duplicated or non-pending
    /// Reference, or the selected provider's refusal of a digest method.
    pub fn detached_payload<'s>(
        &'s mut self,
        references: &[NodeIdentity],
        completion: DetachedCompletion,
    ) -> Result<DetachedPayload<'s, 'view, 'scope, 'inputs, W>, DsigError> {
        if references.is_empty() {
            return Err(DsigError::InvalidRequest {
                reason: "a detached payload needs at least one Reference",
            });
        }
        let targets = self.select_targets(references, completion)?;
        let provider = self.context.provider;
        let mut states = self.work.vector();
        for target in &targets {
            self.work.charge_work(1)?;
            if states.iter().any(|state: &StreamState<'scope>| {
                state.algorithm == target.algorithm && state.chain == target.chain
            }) {
                continue;
            }
            // Every slot, its storage and its insertion work, is admitted
            // before the provider begins any state.
            states.try_push(StreamState {
                algorithm: target.algorithm,
                chain: target.chain,
                state: Box::new(Unstarted),
            })?;
        }
        for slot in &mut *states {
            slot.state = super::super::super::digest::begin_digest(
                provider,
                slot.algorithm,
                self.work.memory(),
            )
            .map_err(|error| DsigError::Reference(error.into()))?;
        }
        let base64 = targets
            .iter()
            .any(|target| target.chain == DetachedChain::Base64)
            .then(Base64Stream::new);
        let fingerprint =
            (!states.iter().any(is_raw_sha256)).then(<sha2::Sha256 as sha2::Digest>::new);
        Ok(DetachedPayload {
            session: self,
            targets,
            states,
            fingerprint,
            base64,
            streamed: 0,
            decoded: 0,
            completion,
            refused: false,
        })
    }

    /// Complete a Reference without transforms with a digest the caller
    /// computed over the payload it paired, when the policy accepts that. The
    /// result records the digest as attested, never as bytes hashed here.
    ///
    /// # Errors
    /// Returns a policy violation when attestation is forbidden, an invalid
    /// request for a non-pending or transformed Reference, or a failure
    /// completing core validation.
    pub fn attest_detached(
        &mut self,
        reference: NodeIdentity,
        digest: &[u8],
        completion: DetachedCompletion,
    ) -> Result<DsigStatus, DsigError> {
        if self.context.policy.detached_digest_attestation
            != crate::policy::DetachedDigestAttestation::Accepted
        {
            return Err(crate::policy::PolicyViolation::AttestedDigestForbidden.into());
        }
        let target = self.select_targets(&[reference], completion)?.pop().ok_or(
            DsigError::InvalidRequest {
                reason: "Reference is not a pending detached Reference",
            },
        )?;
        if target.chain != DetachedChain::Octets {
            return Err(DsigError::InvalidRequest {
                reason: "an attested digest covers only a Reference without transforms",
            });
        }
        self.work
            .charge_work(u64::try_from(digest.len()).map_err(|_| MemoryError::WorkExceeded)?)?;
        let status = digest_status(&target, Some(digest));
        self.complete(
            &[(target, status)],
            None,
            ExternalPayload::Attested,
            completion,
        )?;
        Ok(status)
    }

    /// Every pending Reference eligible under `completion`.
    fn detached_targets(
        &self,
        completion: DetachedCompletion,
    ) -> Result<OwnedVec<Target<W>, W>, DsigError> {
        let mut targets = self.work.vector();
        if completion == DetachedCompletion::FailFast && self.detached_stopped {
            return Ok(targets);
        }
        for (signature, entry) in self.evidence.signatures().iter().enumerate() {
            self.work.charge_work(1)?;
            let Ok(result) = &entry.result else {
                continue;
            };
            let operation = &self.operations[signature].operation;
            if !operation
                .accepted_signature()
                .is_some_and(|crypto| operation.is_executed(crypto))
            {
                continue;
            }
            let mut found = self.work.vector();
            let mut core_failed = false;
            for (set, references) in [
                (ReferenceSet::SignedInfo, &result.signed_info_references),
                (ReferenceSet::Manifest, &result.manifest_references),
            ] {
                for (ordinal, reference) in references.iter().enumerate() {
                    self.work.charge_work(1)?;
                    let pending = matches!(
                        reference.status,
                        DsigStatus::Invalid(FailureReason::ReferenceUnavailable { .. })
                    );
                    let target = match (pending, reference.reference_identity) {
                        (true, Some(identity)) => self.target(signature, set, ordinal, identity)?,
                        _ => None,
                    };
                    if set == ReferenceSet::SignedInfo
                        && reference.status != DsigStatus::Valid
                        && target.is_none()
                    {
                        // A failure the caller cannot repair by streaming.
                        core_failed = true;
                    }
                    if let Some(target) = target {
                        found.try_push(target)?;
                    }
                }
            }
            if completion == DetachedCompletion::FailFast && core_failed {
                continue;
            }
            for target in found.try_drain_all()? {
                targets.try_push(target)?;
            }
        }
        Ok(targets)
    }

    /// Re-read one original pending Reference under the operation's budgets.
    /// A chain needing XML stays on the resident path and is not streamable.
    fn target(
        &self,
        signature: usize,
        set: ReferenceSet,
        ordinal: usize,
        identity: NodeIdentity,
    ) -> Result<Option<Target<W>>, DsigError> {
        let node = self.view.resolve_node(identity)?;
        for descendant in node.descendants() {
            let text = descendant
                .text()
                .filter(|_| descendant.is_text())
                .map_or(0, str::len);
            self.work.charge_work(
                u64::try_from(text)
                    .ok()
                    .and_then(|length| length.checked_add(1))
                    .ok_or(MemoryError::WorkExceeded)?,
            )?;
        }
        // Classify from the element layout first: a chain that cannot stream is
        // never parsed again, so listing it spends no XPath parse allowance.
        let Some(chain) = self.streamable_chain(node)? else {
            return Ok(None);
        };
        let reference = super::super::super::parse::parse_reference_with_xpath_budget(
            node,
            &mut self.budgets.xpath_parse.borrow_mut(),
        )
        .map_err(DsigError::ParseManifestReference)?;
        if !matches!(
            (chain, reference.transforms.as_slice()),
            (DetachedChain::Octets, []) | (DetachedChain::Base64, [Transform::Base64Decode])
        ) {
            return Ok(None);
        }
        // A non-empty fragment selects inside the resource, which the chain
        // parses: streamed octets would be digested whole. Resolution against
        // XML Base never adds a fragment (RFC 3986 section 5.2.2).
        if reference
            .uri
            .as_deref()
            .and_then(|uri| uri.split_once('#'))
            .is_some_and(|(_, fragment)| !fragment.is_empty())
        {
            return Ok(None);
        }
        let reference_index = match &self.evidence.signatures()[signature].result {
            Ok(result) => match set {
                ReferenceSet::SignedInfo => result.signed_info_references[ordinal].reference_index,
                ReferenceSet::Manifest => result.manifest_references[ordinal].reference_index,
            },
            Err(_) => return Ok(None),
        };
        // The expected digest is held for the payload's lifetime: a charged
        // copy, the parse's own buffer released with it.
        let mut expected = self.work.vector();
        expected.try_extend_from_slice(&reference.digest_value)?;
        Ok(Some(Target {
            signature,
            set,
            ordinal,
            reference: identity,
            reference_index,
            algorithm: reference.digest_method,
            expected,
            chain,
        }))
    }

    /// The streamable chain a Reference's `Transforms` layout declares: none, or
    /// exactly one Base64 transform. Anything else needs XML or other work.
    fn streamable_chain(
        &self,
        node: crate::xml::dom::Node<'_, '_>,
    ) -> Result<Option<DetachedChain>, DsigError> {
        let Ok((transforms, _, _)) = super::super::super::parse::inspect_reference_layout(node)
        else {
            return Ok(None);
        };
        let Some(transforms) = transforms else {
            return Ok(Some(DetachedChain::Octets));
        };
        let mut chain = None;
        for child in transforms
            .children()
            .filter(crate::xml::dom::Node::is_element)
        {
            self.work.charge_work(1)?;
            if chain.is_some()
                || !child.has_tag_name((super::super::XMLDSIG_NS, "Transform"))
                || child.attribute("Algorithm")
                    != Some(super::super::super::transforms::BASE64_TRANSFORM_URI)
            {
                return Ok(None);
            }
            chain = Some(DetachedChain::Base64);
        }
        Ok(chain)
    }

    /// The pending targets of `references`, in their order.
    fn select_targets(
        &self,
        references: &[NodeIdentity],
        completion: DetachedCompletion,
    ) -> Result<OwnedVec<Target<W>, W>, DsigError> {
        let mut pending = self.detached_targets(completion)?;
        let mut positions = self.work.vector();
        positions.try_reserve_exact(references.len())?;
        for (position, reference) in references.iter().enumerate() {
            // One comparison per earlier listed Reference and per pending one.
            let comparisons = pending
                .len()
                .checked_add(position)
                .and_then(|count| u64::try_from(count).ok())
                .ok_or(MemoryError::WorkExceeded)?;
            self.work.charge_work(comparisons)?;
            if references[..position].contains(reference) {
                return Err(DsigError::InvalidRequest {
                    reason: "a Reference is listed twice for one detached payload",
                });
            }
            let index = pending
                .iter()
                .position(|target| target.reference == *reference)
                .ok_or(DsigError::InvalidRequest {
                    reason: "Reference is not a pending detached Reference",
                })?;
            positions.try_push(index)?;
        }
        let mut slots = self.work.vector();
        slots.try_reserve_exact(pending.len())?;
        for target in pending.try_drain_all()? {
            slots.try_push(Some(target))?;
        }
        let mut selected = self.work.vector();
        selected.try_reserve_exact(positions.len())?;
        for &index in &positions {
            // Each position names a different pending Reference: duplicates
            // were refused above.
            let target = slots[index]
                .take()
                .expect("each pending Reference is selected once");
            selected.try_push(target)?;
        }
        Ok(selected)
    }

    /// Record completed results, then apply core validation, fail-fast and the
    /// request's acceptance to the session evidence.
    fn complete(
        &mut self,
        results: &[(Target<W>, DsigStatus)],
        fingerprint: Option<[u8; 32]>,
        payload: ExternalPayload,
        completion: DetachedCompletion,
    ) -> Result<(), DsigError> {
        // Everything that can be refused runs in this first pass, before any
        // result is recorded, so a refusal records none: the digest nodes, the
        // hash uses and the Signatures to revalidate. Fail-fast records results
        // up to the first failure in the caller's order, and only theirs.
        let mut digest_nodes = self.work.vector();
        digest_nodes.try_reserve_exact(results.len())?;
        let mut affected = self.work.vector();
        affected.try_reserve_exact(results.len())?;
        for (target, status) in results {
            let retained = &self.operations[target.signature];
            digest_nodes.try_push(
                retained
                    .operation
                    .reference_digest_node(
                        target.reference_index,
                        target.set == ReferenceSet::Manifest,
                    )
                    .ok_or(DsigError::InvalidRequest {
                        reason: "pending detached Reference has no original digest node",
                    })?,
            )?;
            // Hash-use inspection reports what this operation hashed: not an
            // attested digest, and not a chain that failed before a complete
            // digest input existed. A mismatch was still computed.
            if payload == ExternalPayload::Streamed
                && matches!(
                    status,
                    DsigStatus::Valid
                        | DsigStatus::Invalid(FailureReason::ReferenceDigestMismatch { .. })
                )
            {
                let node = self.view.resolve_node(target.reference)?;
                super::super::VerificationCapture::computed_digest(
                    &retained.capture,
                    Some(node.id()),
                )?;
            }
            if !affected.contains(&target.signature) {
                affected.try_push(target.signature)?;
            }
            // The same stop as the recording pass below: a failure counts
            // where the Signature still has a result to record it in.
            let recorded = self.evidence.signatures[target.signature].result.is_ok();
            if recorded
                && *status != DsigStatus::Valid
                && completion == DetachedCompletion::FailFast
            {
                break;
            }
        }
        // The References a fail-fast stop leaves unprocessed are those still
        // awaiting a payload, listed now while every listing can still be
        // refused; an unavailable one no payload can complete keeps its result.
        let mut awaiting = self.work.vector();
        if completion == DetachedCompletion::FailFast {
            for target in self.detached_targets(DetachedCompletion::Complete)?.iter() {
                awaiting.try_push((target.signature, target.set, target.ordinal))?;
            }
        }
        let mut failed = false;
        for ((target, status), &digest_node) in results.iter().zip(&*digest_nodes) {
            let retained = &self.operations[target.signature];
            let accepted = *status == DsigStatus::Valid;
            retained.operation.set_outcome(
                digest_node,
                accepted,
                if accepted {
                    crate::operation::OperationDecisionReason::ReferenceDigestVerified
                } else {
                    crate::operation::OperationDecisionReason::ReferenceDigestRejected
                },
            );
            let entry = &mut self.evidence.signatures[target.signature];
            let Ok(result) = &mut entry.result else {
                continue;
            };
            let reference = match target.set {
                ReferenceSet::SignedInfo => &mut result.signed_info_references[target.ordinal],
                ReferenceSet::Manifest => &mut result.manifest_references[target.ordinal],
            };
            reference.status = *status;
            reference.external_resource_fingerprint = fingerprint;
            reference.external_payload = Some(payload);
            // Fail-fast stopped the first pass at the first failure in the
            // caller's order; the rest stay pending for stop_detached.
            failed |= !accepted;
        }
        if failed && completion == DetachedCompletion::FailFast {
            self.stop_detached(&awaiting);
        }
        // A Signature whose completed core validation is refused while it
        // processes its Manifests records that failure as its result. Every
        // other affected Signature is still revalidated, so no recorded result
        // is left without its Signature's status; the first refusal then ends
        // the operation.
        let mut refusal = None;
        for &signature in &affected {
            if let Err(error) = self.revalidate(signature) {
                refusal.get_or_insert(error);
            }
        }
        if let Some(error) = refusal {
            return Err(error);
        }
        super::super::accept_verification_evidence(
            self.view,
            self.requirement,
            self.expected_targets,
            &mut self.evidence,
        )
    }

    /// Fail-fast: every Reference of `awaiting` still waiting for bytes is
    /// left unprocessed; one this completion recorded keeps its result.
    fn stop_detached(&mut self, awaiting: &[(usize, ReferenceSet, usize)]) {
        self.detached_stopped = true;
        for &(signature, set, ordinal) in awaiting {
            let Ok(result) = &mut self.evidence.signatures[signature].result else {
                continue;
            };
            let reference = match set {
                ReferenceSet::SignedInfo => &mut result.signed_info_references[ordinal],
                ReferenceSet::Manifest => &mut result.manifest_references[ordinal],
            };
            if matches!(
                reference.status,
                DsigStatus::Invalid(FailureReason::ReferenceUnavailable { .. })
            ) {
                reference.status = DsigStatus::NotProcessed;
            }
        }
    }

    /// Recompute one Signature's core status. When its last `SignedInfo`
    /// Reference passes, core validation succeeds (`XMLDSig` 1.1 §3.2) and the
    /// authenticated Manifests are processed exactly as in verification. A
    /// failure stays in the evidence; a spent ceiling also reaches the caller.
    fn revalidate(&mut self, signature: usize) -> Result<(), DsigError> {
        let Ok(result) = &self.evidence.signatures[signature].result else {
            return Ok(());
        };
        let was_valid = result.status == DsigStatus::Valid;
        // NotProcessed is never an overall status: the first actual failure is.
        let first_failure = result
            .signed_info_references
            .iter()
            .find(|reference| matches!(reference.status, DsigStatus::Invalid(_)))
            .map(|reference| reference.status);
        let core_valid = result
            .signed_info_references
            .iter()
            .all(|reference| reference.status == DsigStatus::Valid);
        let reference_count = result.signed_info_references.len();
        if !core_valid {
            if let Ok(result) = &mut self.evidence.signatures[signature].result {
                result.status = first_failure.unwrap_or(result.status);
            }
            return Ok(());
        }
        if was_valid {
            return Ok(());
        }
        let manifests = self.process_manifests(signature, reference_count);
        let entry = &mut self.evidence.signatures[signature];
        let operation = &self.operations[signature].operation;
        match manifests {
            Ok(manifest_references) => {
                if let Ok(result) = &mut entry.result {
                    result.status = DsigStatus::Valid;
                    result.manifest_references = manifest_references;
                    // The Manifest processing this completion ran belongs to
                    // the Signature's audit, after its verification's decisions.
                    let completion = operation.audit(result.policy.identity.as_ref());
                    result.policy.decisions.extend(completion.decisions);
                }
                Ok(())
            }
            Err(error) => {
                let refusal = resource_refusal(&error);
                entry.fail(error, operation);
                refusal.map_or(Ok(()), Err)
            }
        }
    }

    fn process_manifests(
        &mut self,
        signature: usize,
        reference_count: usize,
    ) -> Result<Vec<super::ReferenceResult>, SignatureVerificationPipelineError> {
        let view = self.view;
        let signature_node = view
            .resolve_node(self.evidence.signatures[signature].identity)
            .map_err(DsigError::from)?;
        let remaining = self
            .context
            .policy
            .resources
            .max_references
            .checked_sub(reference_count)
            .ok_or(SignatureVerificationPipelineError::InvalidStructure {
                reason: "SignedInfo exceeds the per-signature Reference limit",
            })?;
        let retained = &mut self.operations[signature];
        let operation = &mut retained.operation;
        let crypto = operation.accepted_signature().ok_or(
            SignatureVerificationPipelineError::InvalidStructure {
                reason: "verified Signature has no accepted crypto node",
            },
        )?;
        let mut core_validation = Vec::with_capacity(reference_count + 1);
        for index in 0..reference_count {
            core_validation.push(operation.reference_digest_node(index, false).ok_or(
                SignatureVerificationPipelineError::InvalidStructure {
                    reason: "SignedInfo Reference has no original digest node",
                },
            )?);
        }
        core_validation.push(crypto);
        super::super::finish_core_validation(
            operation,
            view,
            signature_node,
            &self.resolver,
            &super::super::ManifestVerification {
                context: self.context,
                capture: &retained.capture,
            },
            remaining,
            core_validation,
        )
    }
}

/// A copy of `error` when it is a spent ceiling. Those end the operation; other
/// failures belong to their Signature, whose evidence records them.
fn resource_refusal(error: &DsigError) -> Option<DsigError> {
    match error {
        DsigError::SharedExecution(cause) => Some(DsigError::SharedExecution(*cause)),
        DsigError::Policy(
            violation @ (crate::policy::PolicyViolation::ResourceLimit { .. }
            | crate::policy::PolicyViolation::ResourceLimitExceeded { .. }),
        ) => Some(DsigError::Policy(violation.clone())),
        DsigError::Reference(super::ReferenceProcessingError::SharedExecution(cause)) => Some(
            DsigError::Reference(super::ReferenceProcessingError::SharedExecution(*cause)),
        ),
        DsigError::Reference(super::ReferenceProcessingError::Provider(
            provider @ crate::provider::ProviderError::Resource(_),
        )) => Some(DsigError::Reference(
            super::ReferenceProcessingError::Provider(provider.clone()),
        )),
        _ => None,
    }
}

/// Charge one decoded Base64 block against the operation's Base64 output
/// allowance, then feed it to every Base64 digest state.
fn feed_base64_states(
    states: &mut [StreamState<'_>],
    budget: &super::TransformExecutionBudget,
    count: &mut usize,
    decoded: &[u8],
) -> Result<(), DsigError> {
    budget
        .charge_base64_output(decoded.len())
        .map_err(base64_budget_error)?;
    // Bounded by the Base64 output allowance just charged.
    *count += decoded.len();
    for state in states {
        if state.chain == DetachedChain::Base64 {
            state
                .state
                .update(decoded)
                .map_err(|error| DsigError::Reference(error.into()))?;
        }
    }
    Ok(())
}

/// A Base64 allowance refusal is a resource refusal of the whole completion,
/// as it is of the whole operation on the resident path.
fn base64_budget_error(error: super::TransformError) -> DsigError {
    match error {
        super::TransformError::Policy(violation) => DsigError::Policy(violation),
        error => DsigError::Reference(super::ReferenceProcessingError::Transform(error)),
    }
}

fn is_raw_sha256(state: &StreamState<'_>) -> bool {
    state.algorithm == DigestAlgorithm::Sha256 && state.chain == DetachedChain::Octets
}

fn digest_status<W: Work>(target: &Target<W>, digest: Option<&[u8]>) -> DsigStatus {
    match digest {
        Some(digest) if super::super::super::digest::constant_time_eq(digest, &target.expected) => {
            DsigStatus::Valid
        }
        Some(_) => DsigStatus::Invalid(FailureReason::ReferenceDigestMismatch {
            ref_index: target.reference_index,
        }),
        None => DsigStatus::Invalid(FailureReason::ReferenceProcessingFailure {
            ref_index: target.reference_index,
        }),
    }
}

impl<W: Work> DetachedPayload<'_, '_, '_, '_, W> {
    /// Feed the next chunk of the payload, exactly once and in order.
    ///
    /// # Errors
    /// Returns the policy limit, work or provider refusal. A refused payload
    /// accepts no further chunk and finishes without a result.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), DsigError> {
        if self.refused {
            return Err(DsigError::InvalidRequest {
                reason: "detached payload was already refused",
            });
        }
        let result = self.absorb(chunk);
        self.refused = result.is_err();
        result
    }

    fn absorb(&mut self, chunk: &[u8]) -> Result<(), DsigError> {
        let resources = &self.session.context.policy.resources;
        let streamed = self.streamed.checked_add(chunk.len()).ok_or(
            crate::policy::PolicyViolation::ResourceLimitExceeded {
                resource: crate::policy::resource_name::DETACHED_PAYLOAD_BYTES,
                maximum: resources.max_detached_payload_bytes,
            },
        )?;
        if streamed > resources.max_detached_payload_bytes {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::DETACHED_PAYLOAD_BYTES,
                maximum: resources.max_detached_payload_bytes,
                actual: streamed,
            }
            .into());
        }
        let total = self
            .session
            .detached_streamed
            .get()
            .checked_add(chunk.len())
            .ok_or(crate::policy::PolicyViolation::ResourceLimitExceeded {
                resource: crate::policy::resource_name::AGGREGATE_DETACHED_PAYLOAD_BYTES,
                maximum: resources.max_detached_payload_total_bytes,
            })?;
        if total > resources.max_detached_payload_total_bytes {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::AGGREGATE_DETACHED_PAYLOAD_BYTES,
                maximum: resources.max_detached_payload_total_bytes,
                actual: total,
            }
            .into());
        }
        // Each digest state and a separate fingerprint read every byte once.
        let passes = self
            .states
            .len()
            .checked_add(usize::from(self.fingerprint.is_some()))
            .ok_or(MemoryError::WorkExceeded)?;
        let work = u64::try_from(chunk.len())
            .ok()
            .and_then(|bytes| bytes.checked_mul(u64::try_from(passes).ok()?))
            .ok_or(MemoryError::WorkExceeded)?;
        self.session.work.charge_work(work)?;
        self.streamed = streamed;
        self.session.detached_streamed.set(total);
        if let Some(fingerprint) = &mut self.fingerprint {
            sha2::Digest::update(fingerprint, chunk);
        }
        let provider_error =
            |error: crate::provider::ProviderError| DsigError::Reference(error.into());
        for state in &mut self.states {
            if state.chain == DetachedChain::Octets {
                state.state.update(chunk).map_err(provider_error)?;
            }
        }
        if let Some(base64) = &mut self.base64 {
            let budget = &self.session.budgets.transforms;
            if base64.active() {
                // The raw encoded bytes are charged before filtering, exactly as
                // the resident Base64 transform charges its input.
                budget
                    .charge_base64_input(chunk.len())
                    .map_err(base64_budget_error)?;
            }
            let states = &mut self.states;
            let count = &mut self.decoded;
            base64.feed(chunk, &mut |decoded| {
                feed_base64_states(states, budget, count, decoded)
            })?;
        }
        Ok(())
    }

    /// Finish the payload and record each listed Reference's own result.
    ///
    /// # Errors
    /// Returns an error for a payload refused earlier (its References stay
    /// unavailable), a provider failure, or a failure completing core validation.
    pub fn finish(self) -> Result<(), DsigError> {
        let Self {
            session,
            targets,
            mut states,
            fingerprint,
            base64,
            streamed,
            mut decoded,
            completion,
            refused,
        } = self;
        if refused {
            return Err(DsigError::InvalidRequest {
                reason: "detached payload was already refused",
            });
        }
        let provider_error =
            |error: crate::provider::ProviderError| DsigError::Reference(error.into());
        let budget = &session.budgets.transforms;
        let base64_failure = match base64 {
            Some(base64) => base64
                .finish(&mut |bytes| feed_base64_states(&mut states, budget, &mut decoded, bytes))?
                .is_some(),
            None => false,
        };
        // A Reference this payload gives no data is refused as a resident
        // Reference with no data is; the payload then has no result.
        if session.context.policy.transforms.empty_digest_input
            == crate::policy::EmptyDigestInput::Refuse
            && targets.iter().any(|target| match target.chain {
                DetachedChain::Octets => streamed == 0,
                DetachedChain::Base64 => decoded == 0 && !base64_failure,
            })
        {
            return Err(crate::policy::PolicyViolation::EmptyDigestInput.into());
        }
        let mut digests = session.work.vector();
        digests.try_reserve_exact(states.len())?;
        for mut state in states {
            session
                .work
                .charge_work(state.algorithm.output_len() as u64)?;
            digests.try_push((
                state.algorithm,
                state.chain,
                super::super::super::digest::finish_digest(state.algorithm, &mut *state.state)
                    .map_err(provider_error)?,
            ))?;
        }
        let fingerprint: [u8; 32] = match fingerprint {
            Some(fingerprint) => sha2::Digest::finalize(fingerprint).into(),
            // finish_digest checked the SHA-256 width of the shared raw digest.
            None => digests
                .iter()
                .find(|(algorithm, chain, _)| {
                    *algorithm == DigestAlgorithm::Sha256 && *chain == DetachedChain::Octets
                })
                .and_then(|(_, _, digest)| <[u8; 32]>::try_from(&**digest).ok())
                .ok_or(DsigError::InvalidRequest {
                    reason: "raw SHA-256 digest is missing for the payload fingerprint",
                })?,
        };
        let mut results = session.work.vector();
        results.try_reserve_exact(targets.len())?;
        for target in targets {
            let digest = if target.chain == DetachedChain::Base64 && base64_failure {
                None
            } else {
                digests
                    .iter()
                    .find(|(algorithm, chain, _)| {
                        *algorithm == target.algorithm && *chain == target.chain
                    })
                    .map(|(_, _, digest)| &**digest)
            };
            let status = digest_status(&target, digest);
            results.try_push((target, status))?;
        }
        session.complete(
            &results,
            Some(fingerprint),
            ExternalPayload::Streamed,
            completion,
        )
    }
}
