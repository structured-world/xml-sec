//! Continuations over the original verified document and operation state.

use super::{
    CapturedOperation, Cell, DEFAULT_IMPLICIT_C14N_URI, DigestAlgorithm, DocumentView, DsigError,
    Node, NodeIdentity, OperationExecutionContext, OperationPlanError, OperationResourceIdentity,
    RefCell, ReferenceProcessingError, ReferenceResult, ReferenceSet, ScopedCapture,
    ScopedRequestStorage, SelectedSignatureMethod, SignatureAlgorithm, SignatureEvidence,
    TransformError, TransformExecutionBudget, UriReferenceResolver, VerificationOperationBudgets,
    VerificationRequest, VerifyContext, VerifyEvidence, XMLDSIG_NS, XmlDocument,
    enforce_current_transform_allowed, enforce_transform_allowed, is_xml_whitespace_only,
    transform_chain_uses_implicit_c14n, with_verified_document,
};
use structured_asn1::memory::{MemoryError, OwnedMap, OwnedText, OwnedVec, Work};

mod detached;
pub use detached::*;
mod element;
mod hash_uses;
pub use hash_uses::*;
mod key_info;
pub use key_info::*;
mod key_receipt;
pub use key_receipt::*;
mod lookup;
pub use lookup::*;

type RetainedOperation<'scope, 'inputs, W> = CapturedOperation<
    &'scope crate::policy::VerificationPolicy,
    &'scope VerificationOperationBudgets<'inputs>,
    ScopedCapture<'scope, W>,
>;

/// A verified request's scoped continuation. No document, policy, resolver or
/// budget is reconstructed when selecting a signature or replaying a reference.
pub struct VerifiedSession<'view, 'scope, 'inputs, W: Work> {
    view: DocumentView<'view>,
    context: &'scope VerifyContext<'inputs>,
    budgets: &'scope VerificationOperationBudgets<'inputs>,
    evidence: VerifyEvidence<OwnedVec<SignatureEvidence, W>>,
    operations: OwnedVec<RetainedOperation<'scope, 'inputs, W>, W>,
    resolver: UriReferenceResolver<'view>,
    work: &'scope W,
    replay_active: Cell<bool>,
    // The request's acceptance inputs, applied again after detached completion.
    requirement: super::SignatureRequirement,
    expected_targets: &'inputs [NodeIdentity],
    // Streamed detached bytes across the session, against the aggregate limit.
    detached_streamed: Cell<usize>,
    // Fail-fast completion stopped after a failed detached Reference.
    detached_stopped: bool,
}

/// Verify once, then continue within the same document generation, selected
/// provider, immutable policy, captured inputs and remaining operation budgets.
/// The callback cannot return document- or operation-borrowing handles.
///
/// # Errors
/// Returns an error for invalid request or document policy, refused retained
/// storage/work, or failure of the continuation. Individual verification
/// failures remain available in the scoped evidence.
pub fn with_verified_request<'inputs, W: Work, R>(
    document: &XmlDocument,
    context: &VerifyContext<'inputs>,
    request: &VerificationRequest<'inputs>,
    work: &W,
    continuation: impl for<'view, 'scope> FnOnce(
        VerifiedSession<'view, 'scope, 'inputs, W>,
    ) -> Result<R, DsigError>,
) -> Result<R, DsigError> {
    with_verified_document(
        document,
        context,
        request,
        &ScopedRequestStorage(work),
        |view, context, budgets, evidence, operations, resolver| {
            continuation(VerifiedSession {
                view,
                context,
                budgets,
                evidence,
                operations,
                resolver,
                work,
                replay_active: Cell::new(false),
                requirement: request.signatures,
                expected_targets: request.expected_targets,
                detached_streamed: Cell::new(0),
                detached_stopped: false,
            })
        },
    )
}

/// The exact authenticated parent of a reference instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceParent {
    /// Direct child of this selected Signature's `SignedInfo`.
    SignedInfo(NodeIdentity),
    /// Direct child of an authenticated original Manifest.
    Manifest(NodeIdentity),
}

/// Original reference metadata. Authentication of the instruction is separate
/// from the historical target digest result and conservative content coverage.
#[derive(Debug)]
pub struct AuthenticatedReference<'a> {
    /// Original document/generation-bound Reference identity.
    pub identity: NodeIdentity,
    /// Exact original `SignedInfo` or Manifest parent.
    pub parent: ReferenceParent,
    /// Original URI attribute, preserving omitted versus empty.
    pub uri: Option<&'a str>,
    /// Original Type attribute; not inferred from target shape.
    pub reference_type: Option<&'a str>,
    /// Historical result, absent when target execution was not completed.
    pub result: Option<&'a ReferenceResult>,
    /// Observed resource provenance, not a guess from URI spelling or a missing target.
    pub location: ReferenceLocation,
}

/// The original admitted resource route. `Unchecked` does not mean detached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceLocation {
    /// Original same-document target observed by reference verification.
    SameDocument(NodeIdentity),
    /// Admitted external lookup, with fingerprint only when bytes were supplied.
    Detached(Option<[u8; 32]>),
    /// No completed resource provenance was recorded.
    Unchecked,
}

/// Instruction discovery completeness, not a claim that every target is valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogueCompleteness {
    /// All authenticated original instructions were visited.
    Complete,
    /// Original authenticated instructions were not processed by verification.
    Unchecked(NodeIdentity),
    /// An authenticated Manifest has not completed discovery/processing.
    Incomplete(NodeIdentity),
}

/// Visitor refusal remains distinct from XML/policy/resource processing errors.
#[derive(Debug)]
pub enum CatalogueError<E> {
    /// Original processing failure.
    Processing(DsigError),
    /// Original caller cause, without string conversion or boxing.
    Visitor(E),
}

fn flatten_catalogue<T, E>(
    result: Result<T, CatalogueError<CatalogueError<E>>>,
) -> Result<T, CatalogueError<E>> {
    match result {
        Ok(value) => Ok(value),
        Err(CatalogueError::Processing(error)) => Err(CatalogueError::Processing(error)),
        Err(CatalogueError::Visitor(error)) => Err(error),
    }
}

/// Where the original property supplies its URI. Attribute lookup uses an
/// expanded name; simple content joins only direct text/CDATA in source order.
#[derive(Clone, Copy, Debug)]
pub enum LexicalSource<'a> {
    /// Exact original attribute; absence is not an empty URI.
    Attribute {
        /// Namespace URI, or no namespace (default namespaces do not apply to attributes).
        namespace: Option<&'a str>,
        /// Local name within that namespace.
        local_name: &'a str,
    },
    /// Simple content; nested elements are malformed, comments/PIs contribute no text.
    SimpleContent,
}

/// Semantic resolution facts, independent of terminal processing failures.
#[derive(Debug)]
pub enum ReferenceResolution<'a> {
    /// The selected attribute is absent.
    Absent,
    /// Simple content contains an element child.
    Malformed,
    /// The original URI is outside the implemented same-document grammar.
    /// Policy and resource refusal are processing errors, not this disposition.
    Unsupported,
    /// The admitted URI selects caller-owned external data, not an original XML Reference.
    Detached,
    /// The ID is missing or ambiguous under the operation's ID registrations.
    Unresolved,
    /// Original target is not a ds:Reference.
    NotReference(NodeIdentity),
    /// Original target instruction is not authenticated by this selected Signature.
    Unauthenticated(NodeIdentity),
    /// Original authenticated instruction, including exact parent and historical status.
    Reference(AuthenticatedReference<'a>),
}

enum LexicalValue<'a, W: Work> {
    Borrowed(&'a str),
    Joined(OwnedText<W>),
}
impl<W: Work> LexicalValue<'_, W> {
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(value) => value,
            // Appending original semantic str fragments preserves UTF-8. This
            // view must not perform another unadmitted full-prefix validation.
            Self::Joined(value) => value.as_str(),
        }
    }
}

/// A selected signature, bound to this request rather than an aggregate boolean.
pub struct SelectedSignature<'session, 'view, 'scope, 'inputs, W: Work, Q: Work = W> {
    session: &'session VerifiedSession<'view, 'scope, 'inputs, W>,
    index: usize,
    work: &'session Q,
    results: OwnedMap<NodeIdentity, (ReferenceSet, usize), Q>,
    replays: RefCell<OwnedVec<ReplayRecord, Q>>,
}

impl<'view, 'scope, 'inputs, W: Work> VerifiedSession<'view, 'scope, 'inputs, W> {
    /// The transform options of a replay: a stylesheet reads within the
    /// external-resource budget the verification's references were read in.
    fn replay_options(&self) -> super::super::transforms::TransformOptions<'_> {
        let options = self.context.transform_options();
        #[cfg(feature = "xslt")]
        let options = options.external_resource_budget(self.resolver.external_resource_budget());
        options
    }

    /// Original immutable view; identities never cross a second parse/projection.
    pub fn view(&self) -> DocumentView<'view> {
        self.view
    }
    /// Results of the original verification. Inspect errors and target status
    /// independently of selected instruction authentication.
    pub fn evidence(&self) -> &VerifyEvidence<OwnedVec<SignatureEvidence, W>> {
        &self.evidence
    }

    /// Transfer independently owned result facts with their retained account.
    /// This transfers no document or operation borrow and no replay capability.
    pub fn into_evidence(self) -> VerifyEvidence<OwnedVec<SignatureEvidence, W>> {
        self.evidence
    }

    /// Select only a Signature whose original cryptographic decision succeeded.
    /// A failed child Manifest digest does not erase that decision.
    ///
    /// # Errors
    /// Returns an error for foreign/stale or unauthenticated signatures,
    /// retained capture failure, or refused selection work/storage.
    pub fn select_signature(
        &self,
        identity: NodeIdentity,
    ) -> Result<SelectedSignature<'_, 'view, 'scope, 'inputs, W>, DsigError> {
        self.select_signature_in(identity, self.work)
    }

    /// Continue an original authenticated signature with a separate current
    /// execution. Query scratch cannot escape the callback; the document,
    /// provider, policy, authentication and retained storage remain original.
    /// Selection, inspection, resolution and transform replay spend `work`;
    /// the original compiled policy's cumulative allowances are not reset.
    /// Use `select_signature` instead to retain producer-funded execution.
    ///
    /// # Errors
    /// Returns a processing error when selection fails identity, authentication,
    /// retained-state, or current-resource checks. Preserves visitor errors.
    pub fn with_query<Q: Work, R, E>(
        &self,
        identity: NodeIdentity,
        work: &Q,
        visitor: impl for<'query> FnOnce(
            SelectedSignature<'query, 'view, 'scope, 'inputs, W, Q>,
        ) -> Result<R, E>,
    ) -> Result<R, CatalogueError<E>> {
        let selected = self
            .select_signature_in(identity, work)
            .map_err(CatalogueError::Processing)?;
        visitor(selected).map_err(CatalogueError::Visitor)
    }

    fn select_signature_in<'query, Q: Work>(
        &'query self,
        identity: NodeIdentity,
        work: &'query Q,
    ) -> Result<SelectedSignature<'query, 'view, 'scope, 'inputs, W, Q>, DsigError> {
        let index = self.authenticated_signature_in(identity, work)?;
        let entry = &self.evidence.signatures()[index];
        let mut results = work.map();
        if let Ok(result) = &entry.result {
            for (set, entries) in [
                (ReferenceSet::SignedInfo, &result.signed_info_references),
                (ReferenceSet::Manifest, &result.manifest_references),
            ] {
                for (ordinal, reference) in entries.iter().enumerate() {
                    work.charge_work(1)?;
                    if let Some(node) = reference.reference_identity
                        && results.try_insert(node, (set, ordinal))?.is_some()
                    {
                        return Err(DsigError::InvalidRequest {
                            reason: "ambiguous original Reference evidence",
                        });
                    }
                }
            }
        }
        Ok(SelectedSignature {
            session: self,
            index,
            work,
            results,
            replays: RefCell::new(work.vector()),
        })
    }

    // Key-only queries reuse authentication without allocating a Reference
    // index or charging the completed verification's producer-local execution.
    fn authenticated_signature_in<Q: Work>(
        &self,
        identity: NodeIdentity,
        work: &Q,
    ) -> Result<usize, DsigError> {
        work.charge_work(1)?;
        self.view.resolve_node(identity)?;
        for (index, entry) in self.evidence.signatures().iter().enumerate() {
            work.charge_work(1)?;
            if entry.identity != identity {
                continue;
            }
            let retained = &self.operations[index];
            if let Some(error) = retained.capture.failure.get() {
                return Err(error.into());
            }
            let operation = &retained.operation;
            operation.validate_document_view(self.view)?;
            work.charge_work(
                u64::try_from(operation.decision_count()).map_err(|_| MemoryError::WorkExceeded)?,
            )?;
            if operation.accepted_signature().is_none() {
                return Err(DsigError::InvalidRequest {
                    reason: "selected Signature is not authenticated",
                });
            }
            return Ok(index);
        }
        Err(DsigError::InvalidRequest {
            reason: "Signature is not part of this request",
        })
    }

    fn signature_method_in<Q: Work>(
        &self,
        index: usize,
        work: &Q,
    ) -> Result<SelectedSignatureMethod, DsigError> {
        work.charge_work(1)?;
        let retained = &self.operations[index];
        retained.operation.validate_document_view(self.view)?;
        if let Some(error) = retained.capture.failure.get() {
            return Err(error.into());
        }
        retained
            .capture
            .method
            .get()
            .ok_or(DsigError::InvalidRequest {
                reason: "selected Signature has no original method receipt",
            })
    }
}

impl<'scope, 'inputs, W: Work, Q: Work> SelectedSignature<'_, '_, 'scope, 'inputs, W, Q> {
    fn operation(
        &self,
    ) -> &OperationExecutionContext<
        &'scope crate::policy::VerificationPolicy,
        &'scope VerificationOperationBudgets<'inputs>,
    > {
        &self.session.operations[self.index].operation
    }
    fn signature(&self) -> Result<Node<'_, '_>, DsigError> {
        Ok(self
            .session
            .view
            .resolve_node(self.session.evidence.signatures()[self.index].identity)?)
    }
    fn authenticates_element(&self, node: Node<'_, '_>) -> Result<bool, DsigError> {
        let signature = self.signature()?;
        for ancestor in node.ancestors() {
            self.work.charge_work(1)?;
            if ancestor.has_tag_name((XMLDSIG_NS, "SignedInfo"))
                && ancestor.parent() == Some(signature)
            {
                return Ok(true);
            }
            if self
                .operation()
                .is_authenticated(self.session.view.node_identity(ancestor))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn classify_reference_target(
        &self,
        target: Result<Option<Node<'_, '_>>, TransformError>,
    ) -> Result<ReferenceResolution<'_>, DsigError> {
        let target = match target {
            Ok(target) => target,
            Err(
                TransformError::UnsupportedUri(_)
                | TransformError::AccountedUnsupportedUri(_)
                | TransformError::InvalidFragment,
            ) => return Ok(ReferenceResolution::Unsupported),
            Err(error) => {
                return Err(DsigError::Reference(
                    ReferenceProcessingError::UriDereference(error),
                ));
            }
        };
        let Some(target) = target else {
            return Ok(ReferenceResolution::Unresolved);
        };
        let identity = self.session.view.node_identity(target);
        if !target.has_tag_name((XMLDSIG_NS, "Reference")) {
            return Ok(ReferenceResolution::NotReference(identity));
        }
        match self.descriptor(identity)? {
            Some(reference) => Ok(ReferenceResolution::Reference(reference)),
            None => Ok(ReferenceResolution::Unauthenticated(identity)),
        }
    }

    fn resolve_detached_reference(
        &self,
        node: Node<'_, '_>,
        uri: &str,
    ) -> Result<ReferenceResolution<'_>, DsigError> {
        let resolved = crate::c14n::xml_base::resolve_uri_from_node_in(
            node,
            uri,
            None,
            self.session.budgets.transforms.xml_base_resolution(),
            &crate::c14n::scratch::Accounted(self.work),
        )
        .map_err(super::super::uri::map_xml_base_execution_error)
        .map_err(|error| DsigError::Reference(ReferenceProcessingError::UriDereference(error)))?;
        // The written URI is external, so its resolution is judged by its
        // location only: a relative URI under a remote xml:base is remote,
        // and `.` without a base resolves to "", a local URI rather than the
        // empty same-document reference.
        let location = crate::xmldsig::ExternalUriLocation::of_read(
            resolved.as_str(),
            self.session.context.plain_path_reading,
        );
        if !self
            .session
            .context
            .policy
            .uris
            .references
            .allows_location(location)
        {
            return Err(crate::policy::PolicyViolation::Uri {
                operation: "extension reference resolution",
                reason: "resolved reference URI location is not permitted",
            }
            .into());
        }
        Ok(ReferenceResolution::Detached)
    }

    fn resolve_reference_uri(
        &self,
        node: Node<'_, '_>,
        uri: &str,
    ) -> Result<ReferenceResolution<'_>, DsigError> {
        self.work
            .charge_work(u64::try_from(uri.len()).map_err(|_| MemoryError::WorkExceeded)?)?;
        if !self
            .session
            .context
            .policy
            .uris
            .references
            .allows_written(uri)
        {
            return Err(crate::policy::PolicyViolation::Uri {
                operation: "extension reference resolution",
                reason: "reference URI class is not permitted",
            }
            .into());
        }
        if !uri.is_empty() && !uri.starts_with('#') {
            return self.resolve_detached_reference(node, uri);
        }
        let target = self.session.resolver.node_for_same_document_reference_in(
            uri,
            Some(self.session.budgets.transforms.node_set_materialization()),
            &crate::c14n::scratch::Accounted(self.work),
        );
        self.classify_reference_target(target)
    }

    /// Resolve from the authenticated original property's lexical source, using
    /// this request's URI grammar, ID registrations, policy and XML Base budget.
    /// No network fetch, independent ID scan or fabricated Reference is involved.
    ///
    /// # Errors
    /// Returns an error for invalid document identity or property type, denied
    /// URI policy, exhausted current resources, or failed bounded resolution.
    pub fn resolve_reference(
        &self,
        property: NodeIdentity,
        source: LexicalSource<'_>,
    ) -> Result<ReferenceResolution<'_>, DsigError> {
        self.work.charge_work(1)?;
        self.operation().validate_document_view(self.session.view)?;
        let node = self.session.view.resolve_node(property)?;
        if !node.is_element() {
            return Err(DsigError::InvalidRequest {
                reason: "reference property must be an element",
            });
        }
        if !self.authenticates_element(node)? {
            return Ok(ReferenceResolution::Unauthenticated(property));
        }
        let value = match source {
            LexicalSource::Attribute {
                namespace,
                local_name,
            } => {
                let mut value = None;
                for attribute in node.attributes() {
                    let bytes = attribute
                        .name()
                        .len()
                        .checked_add(attribute.namespace().map_or(0, str::len))
                        .and_then(|n| n.checked_add(1))
                        .ok_or(MemoryError::WorkExceeded)?;
                    self.work.charge_work(
                        u64::try_from(bytes).map_err(|_| MemoryError::WorkExceeded)?,
                    )?;
                    if attribute.name() == local_name && attribute.namespace() == namespace {
                        value = Some(attribute.value());
                        break;
                    }
                }
                let Some(value) = value else {
                    return Ok(ReferenceResolution::Absent);
                };
                LexicalValue::Borrowed(value)
            }
            LexicalSource::SimpleContent => {
                let mut value = LexicalValue::Borrowed("");
                for child in node.children() {
                    self.work.charge_work(1)?;
                    if child.is_element() {
                        return Ok(ReferenceResolution::Malformed);
                    }
                    let Some(text) = child.text().filter(|_| child.is_text()) else {
                        continue;
                    };
                    match &mut value {
                        LexicalValue::Borrowed(first) if first.is_empty() => *first = text,
                        LexicalValue::Borrowed(first) => {
                            let mut joined = OwnedText::try_from_str(first, self.work)?;
                            joined.try_push_str(text)?;
                            value = LexicalValue::Joined(joined);
                        }
                        LexicalValue::Joined(joined) => joined.try_push_str(text)?,
                    }
                }
                value
            }
        };
        self.resolve_reference_uri(node, value.as_str())
    }
    fn parent(&self, reference: Node<'_, '_>) -> Result<Option<ReferenceParent>, DsigError> {
        if !reference.has_tag_name((XMLDSIG_NS, "Reference")) {
            return Ok(None);
        }
        let Some(parent) = reference.parent() else {
            return Ok(None);
        };
        let signature = self.signature()?;
        let view = self.session.view;
        if parent.has_tag_name((XMLDSIG_NS, "SignedInfo")) && parent.parent() == Some(signature) {
            return Ok(Some(ReferenceParent::SignedInfo(
                view.node_identity(parent),
            )));
        }
        if !parent.has_tag_name((XMLDSIG_NS, "Manifest")) {
            return Ok(None);
        }
        for ancestor in parent.ancestors() {
            self.work.charge_work(1)?;
            if self
                .operation()
                .is_authenticated(view.node_identity(ancestor))
            {
                return Ok(Some(ReferenceParent::Manifest(view.node_identity(parent))));
            }
        }
        Ok(None)
    }
    fn descriptor(
        &self,
        reference: NodeIdentity,
    ) -> Result<Option<AuthenticatedReference<'_>>, DsigError> {
        self.work.charge_work(1)?;
        self.operation().validate_document_view(self.session.view)?;
        let node = self.session.view.resolve_node(reference)?;
        let Some(parent) = self.parent(node)? else {
            return Ok(None);
        };
        self.descriptor_in_parent(node, parent).map(Some)
    }

    fn descriptor_in_parent<'a>(
        &'a self,
        node: Node<'a, 'a>,
        parent: ReferenceParent,
    ) -> Result<AuthenticatedReference<'a>, DsigError> {
        let reference = self.session.view.node_identity(node);
        let result = match self.results.get(&reference, self.work)? {
            Some((set, index)) => self.session.evidence.signatures()[self.index]
                .result
                .as_ref()
                .ok()
                .map(|result| match set {
                    ReferenceSet::SignedInfo => &result.signed_info_references[*index],
                    ReferenceSet::Manifest => &result.manifest_references[*index],
                }),
            None => None,
        };
        // Admit both URI/Type attribute lookups before performing them. Their
        // fixed names bound each comparison; values themselves remain borrowed.
        for _ in node.attributes() {
            self.work.charge_work(9)?;
        }
        Ok(AuthenticatedReference {
            identity: reference,
            parent,
            uri: node.attribute("URI"),
            reference_type: node.attribute("Type"),
            result,
            location: if let Some(target) = result.and_then(|result| result.target_identity) {
                ReferenceLocation::SameDocument(target)
            } else {
                match self
                    .session
                    .budgets
                    .resolved_reference_resources
                    .borrow()
                    .get(&node.id())
                {
                    Some(OperationResourceIdentity::BorrowedExternal { uri, .. }) => {
                        ReferenceLocation::Detached(
                            self.session.budgets.external_resource_fingerprint(
                                uri,
                                &self.session.resolver,
                                None,
                            ),
                        )
                    }
                    Some(OperationResourceIdentity::MissingExternal) => {
                        ReferenceLocation::Detached(None)
                    }
                    _ => ReferenceLocation::Unchecked,
                }
            },
        })
    }

    /// Paid, single-pass original catalogue. No repeated ordinal rescanning;
    /// callbacks borrow descriptors and may retain only copied stable identities.
    ///
    /// # Errors
    /// Returns a processing error for invalid retained state or exhausted query
    /// resources. Preserves the visitor's original error separately.
    pub fn visit_authenticated_references<E>(
        &self,
        mut visitor: impl for<'a> FnMut(AuthenticatedReference<'a>) -> Result<(), E>,
    ) -> Result<CatalogueCompleteness, CatalogueError<E>> {
        flatten_catalogue(self.visit_reference_instructions(|node, parent, _| {
            let reference = self
                .descriptor_in_parent(node, parent)
                .map_err(CatalogueError::Processing)?;
            visitor(reference).map_err(CatalogueError::Visitor)
        }))
    }

    fn visit_reference_instructions<E>(
        &self,
        mut visitor: impl for<'a> FnMut(
            Node<'a, 'a>,
            ReferenceParent,
            Option<Node<'a, 'a>>,
        ) -> Result<(), E>,
    ) -> Result<CatalogueCompleteness, CatalogueError<E>> {
        let mut completeness = CatalogueCompleteness::Complete;
        let mut references = 0;
        let maximum = self.session.context.policy.resources.max_references;
        self.operation()
            .validate_document_view(self.session.view)
            .map_err(|error| CatalogueError::Processing(error.into()))?;
        for node in self.session.view.document().descendants() {
            self.work
                .charge_work(1)
                .map_err(|error| CatalogueError::Processing(error.into()))?;
            if node.has_tag_name((XMLDSIG_NS, "Manifest"))
                && self
                    .authenticates_element(node)
                    .map_err(CatalogueError::Processing)?
            {
                let mut count = 0;
                let mut malformed = false;
                for child in node.children() {
                    self.work
                        .charge_work(1)
                        .map_err(|error| CatalogueError::Processing(error.into()))?;
                    if child.has_tag_name((XMLDSIG_NS, "Reference")) {
                        count += 1;
                    } else if child.is_element() {
                        malformed = true;
                    } else if child.is_text() {
                        let text = child.text().unwrap_or_default();
                        self.work
                            .charge_work(text.len() as u64)
                            .map_err(|error| CatalogueError::Processing(error.into()))?;
                        if !is_xml_whitespace_only(text) {
                            malformed = true;
                        }
                    }
                }
                if (malformed || count == 0)
                    && !matches!(completeness, CatalogueCompleteness::Incomplete(_))
                {
                    completeness =
                        CatalogueCompleteness::Incomplete(self.session.view.node_identity(node));
                }
            }
            if !node.has_tag_name((XMLDSIG_NS, "Reference")) {
                continue;
            }
            let Some(parent) = self.parent(node).map_err(CatalogueError::Processing)? else {
                continue;
            };
            let identity = self.session.view.node_identity(node);
            if references == maximum {
                return Err(CatalogueError::Processing(
                    crate::policy::PolicyViolation::ResourceLimit {
                        resource: crate::policy::resource_name::SIGNATURE_REFERENCES,
                        maximum,
                        actual: references + 1,
                    }
                    .into(),
                ));
            }
            references += 1;
            self.work
                .charge_work(128)
                .map_err(|error| CatalogueError::Processing(error.into()))?;
            for child in node.children() {
                let text = child.text().filter(|_| child.is_text()).map_or(0, str::len);
                let cost = u64::try_from(text)
                    .ok()
                    .and_then(|length| length.checked_add(128))
                    .ok_or_else(|| CatalogueError::Processing(MemoryError::WorkExceeded.into()))?;
                self.work
                    .charge_work(cost)
                    .map_err(|error| CatalogueError::Processing(error.into()))?;
            }
            let method = super::super::parse::inspect_reference_layout(node)
                .ok()
                .map(|(_, method, _)| method);
            if method.is_none() {
                if !matches!(completeness, CatalogueCompleteness::Incomplete(_)) {
                    completeness = CatalogueCompleteness::Incomplete(identity);
                }
            } else if let ReferenceParent::Manifest(parent) = parent
                && matches!(completeness, CatalogueCompleteness::Complete)
                && self.session.context.policy.manifest_processing
                    == crate::policy::ManifestProcessing::Ignore
            {
                completeness = CatalogueCompleteness::Unchecked(parent);
            }
            visitor(node, parent, method).map_err(CatalogueError::Visitor)?;
        }
        Ok(completeness)
    }
}

/// Final node-set coercion. Explicit final C14N transforms already produce
/// octets and therefore take precedence over either implicit mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayMode {
    /// `XMLDSig` 1.1 §4.3.3.2 implicit C14N 1.0.
    ReferenceOutput,
    /// Original timestamp `CanonicalizationMethod` node, including parameters.
    Timestamp(NodeIdentity),
}

/// Missing explicitly supplied external bytes are diagnostic, not a successful
/// empty output. Policy, malformed XML and processing failures remain errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayOutcome {
    /// The receiver obtained the entire output.
    Complete,
    /// The request did not supply an admitted external resource the
    /// Reference needs: its own input from the captured caller map, or a
    /// stylesheet module its transforms import or include that the stylesheet
    /// source lacks.
    Unavailable(ExternalResourceUnavailable),
}

/// An admitted external resource of a Reference was absent: its input from
/// the captured caller map, or a stylesheet module from the stylesheet source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalResourceUnavailable {
    /// Original authenticated Reference whose resource was absent.
    pub reference: NodeIdentity,
}

/// Typed sticky receiver failure, independent of XML processing failure.
#[derive(Debug)]
pub enum ReplayError<E> {
    /// XML, policy, provenance or resource failure.
    Processing(DsigError),
    /// Original receiver error.
    Receiver(E),
}
/// Replay parse failures keep shared-execution exhaustion distinct from
/// malformed reference content.
fn replay_parse_failure<E>(error: super::super::parse::ParseError) -> ReplayError<E> {
    match error {
        super::super::parse::ParseError::Transform(TransformError::C14n(
            crate::c14n::C14nError::SharedExecution(error),
        )) => ReplayError::Processing(error.into()),
        error => ReplayError::Processing(DsigError::ParseManifestReference(error)),
    }
}

/// The outcome of replaying the transforms of `reference`: a stylesheet module
/// the caller's source lacks leaves it unavailable, as verification reports
/// it; any other failure stands.
fn replayed<E>(
    result: Result<(), ReplayError<E>>,
    reference: NodeIdentity,
) -> Result<ReplayOutcome, ReplayError<E>> {
    match result {
        Ok(()) => Ok(ReplayOutcome::Complete),
        Err(ReplayError::Processing(DsigError::Reference(
            ReferenceProcessingError::Transform(TransformError::ExternalResourceUnavailable(_)),
        ))) => Ok(ReplayOutcome::Unavailable(ExternalResourceUnavailable {
            reference,
        })),
        Err(error) => Err(error),
    }
}

impl<E> From<TransformError> for ReplayError<E> {
    fn from(error: TransformError) -> Self {
        Self::Processing(match error {
            TransformError::C14n(crate::c14n::C14nError::SharedExecution(error)) => error.into(),
            error => ReferenceProcessingError::Transform(error).into(),
        })
    }
}
impl<E> From<OperationPlanError> for ReplayError<E> {
    fn from(error: OperationPlanError) -> Self {
        Self::Processing(error.into())
    }
}

struct ReplayWriter<'a, W: Work, E, F> {
    work: &'a W,
    budget: &'a TransformExecutionBudget,
    canonicalizing: bool,
    receiver: &'a mut F,
    failure: Option<ReplayError<E>>,
}

struct ReplayTerminal<'a, W: Work, E, F> {
    work: &'a W,
    receiver: &'a mut F,
    timestamp: Option<(crate::c14n::C14nAlgorithm, Option<&'a str>)>,
    error: core::marker::PhantomData<fn() -> E>,
}

impl<'a, W: Work, E, F: FnMut(&[u8]) -> Result<(), E>>
    super::super::transforms::TransformTerminal<crate::c14n::scratch::Accounted<'a, W>>
    for ReplayTerminal<'a, W, E, F>
{
    type Output = ();
    type Error = ReplayError<E>;

    #[expect(
        clippy::expect_used,
        reason = "execution data without bytes holds nodes, and the implicit C14N URI is a known constant"
    )]
    fn finish<D: crate::xml::dom::storage::Storage>(
        self,
        data: super::super::transforms::ExecutionData<
            '_,
            crate::c14n::scratch::Accounted<'a, W>,
            D,
        >,
        explicit: Option<(&crate::c14n::C14nAlgorithm, Option<&str>)>,
        budget: &TransformExecutionBudget,
    ) -> Result<(), ReplayError<E>> {
        let mut output = ReplayWriter {
            work: self.work,
            budget,
            canonicalizing: data.nodes().is_some(),
            receiver: self.receiver,
            failure: None,
        };
        let result = if let Some(bytes) = data.binary() {
            use crate::c14n::sink::ByteSink as _;
            output.write_bytes(bytes)
        } else {
            let nodes = data.nodes().expect("execution has nodes or bytes");
            let implicit = crate::c14n::C14nAlgorithm::from_uri(DEFAULT_IMPLICIT_C14N_URI)
                .expect("constant C14N URI");
            let algorithm = explicit
                .map(|(algorithm, _)| algorithm)
                .or(self.timestamp.as_ref().map(|(algorithm, _)| algorithm))
                .unwrap_or(&implicit);
            let prefixes = if explicit.is_none() {
                self.timestamp.as_ref().and_then(|(_, prefixes)| *prefixes)
            } else {
                explicit.and_then(|(_, prefixes)| prefixes)
            };
            crate::c14n::canonicalize_visible_to_writer_accounted(
                nodes.document(),
                Some(nodes),
                algorithm,
                super::super::transforms::replay_output_limit(budget),
                budget.xml_base_resolution(),
                &mut output,
                self.work,
                prefixes,
            )
        };
        if let Some(error) = output.failure {
            return Err(error);
        }
        result.map_err(|error| match error {
            crate::c14n::C14nError::SharedExecution(error) => ReplayError::Processing(error.into()),
            error => super::super::transforms::replay_c14n_error(error, budget).into(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplayState {
    Pending,
    Complete,
    Unavailable,
    Rejected,
}
struct ReplayRecord {
    signature: NodeIdentity,
    reference: NodeIdentity,
    state: ReplayState,
}

struct AdmittedReplay<'a, W: Work> {
    records: &'a RefCell<OwnedVec<ReplayRecord, W>>,
    active: &'a Cell<bool>,
    index: usize,
}
impl<W: Work> AdmittedReplay<'_, W> {
    fn finish<E>(&self, result: &Result<ReplayOutcome, ReplayError<E>>) {
        self.records.borrow_mut()[self.index].state = match result {
            Ok(ReplayOutcome::Complete) => ReplayState::Complete,
            Ok(ReplayOutcome::Unavailable(_)) => ReplayState::Unavailable,
            Err(_) => ReplayState::Rejected,
        };
    }
}
impl<W: Work> Drop for AdmittedReplay<'_, W> {
    fn drop(&mut self) {
        let mut records = self.records.borrow_mut();
        if records[self.index].state == ReplayState::Pending {
            records[self.index].state = ReplayState::Rejected;
        }
        self.active.set(false);
    }
}
/// The session's running replay, ended when this goes out of scope.
struct ActiveReplay<'a>(&'a Cell<bool>);

impl<'a> ActiveReplay<'a> {
    fn start(active: &'a Cell<bool>) -> Self {
        active.set(true);
        Self(active)
    }
}

impl Drop for ActiveReplay<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

impl<W: Work, E, F: FnMut(&[u8]) -> Result<(), E>> ReplayWriter<'_, W, E, F> {
    fn deliver(&mut self, bytes: &[u8]) -> Result<(), ReplayError<E>> {
        // The receiver sees only nonempty chunks; empty output delivers none.
        if bytes.is_empty() {
            return Ok(());
        }
        let units = u64::try_from(bytes.len())
            .map_err(|_| ReplayError::Processing(MemoryError::WorkExceeded.into()))?;
        self.work
            .charge_work(units)
            .map_err(|error| ReplayError::Processing(error.into()))?;
        if self.canonicalizing {
            super::super::transforms::charge_replay_output(self.budget, bytes.len())?;
        }
        (self.receiver)(bytes).map_err(ReplayError::Receiver)
    }
}

// The canonical serializer stops at the refusal; `finish` reports the
// retained typed failure instead of the serializer's error.
impl<W: Work, E, F: FnMut(&[u8]) -> Result<(), E>> crate::c14n::sink::ByteSink
    for ReplayWriter<'_, W, E, F>
{
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), crate::c14n::C14nError> {
        self.deliver(bytes).map_err(|error| {
            self.failure = Some(error);
            crate::c14n::C14nError::OutputRefused
        })
    }
}

impl<W: Work, Q: Work> SelectedSignature<'_, '_, '_, '_, W, Q> {
    /// Re-execute an authenticated instruction, not its historical digest test.
    /// EN 319 132-1 V1.3.1 §5.5.3 steps 3/6 and Note 2 deliberately permit
    /// renewal without recomputing the original digest algorithm.
    /// <https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf>
    ///
    /// # Errors
    /// Returns a processing error for unauthenticated instructions, invalid
    /// retained state, reentrancy, policy/resource refusal, or transform failure.
    /// Preserves receiver errors separately from processing failures.
    pub fn replay_reference<E>(
        &self,
        reference: NodeIdentity,
        mode: ReplayMode,
        receiver: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<ReplayOutcome, ReplayError<E>> {
        self.work
            .charge_work(
                u64::try_from(self.operation().decision_count())
                    .map_err(|_| ReplayError::Processing(MemoryError::WorkExceeded.into()))?,
            )
            .map_err(|error| ReplayError::Processing(error.into()))?;
        self.operation()
            .run_reference_replay(self.session.view, reference, || {
                self.replay_admitted(reference, mode, receiver)
            })
    }

    fn replay_admitted<E>(
        &self,
        reference: NodeIdentity,
        mode: ReplayMode,
        receiver: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<ReplayOutcome, ReplayError<E>> {
        let processing = ReplayError::Processing;
        let descriptor = self
            .descriptor(reference)
            .map_err(processing)?
            .ok_or_else(|| {
                processing(DsigError::InvalidRequest {
                    reason: "Reference instruction is not authenticated by selected Signature",
                })
            })?;
        if matches!(descriptor.parent, ReferenceParent::Manifest(_))
            && self.session.context.policy.manifest_processing
                == crate::policy::ManifestProcessing::Ignore
        {
            return Err(processing(
                crate::policy::PolicyViolation::ManifestProcessingDisabled.into(),
            ));
        }
        if self.session.replay_active.get() {
            return Err(processing(DsigError::InvalidRequest {
                reason: "reentrant replay would reset the active transform chain",
            }));
        }
        let index = {
            let mut records = self.replays.borrow_mut();
            let index = records.len();
            records
                .try_push(ReplayRecord {
                    signature: self.session.evidence.signatures()[self.index].identity,
                    reference,
                    state: ReplayState::Pending,
                })
                .map_err(|error| processing(error.into()))?;
            debug_assert_eq!(records[index].reference, reference);
            debug_assert_eq!(
                records[index].signature,
                self.session.evidence.signatures()[self.index].identity
            );
            index
        };
        self.session.replay_active.set(true);
        let admission = AdmittedReplay {
            records: &self.replays,
            active: &self.session.replay_active,
            index,
        };
        let result = self.replay_instruction(&descriptor, mode, receiver);
        admission.finish(&result);
        result
    }

    fn validate_replay_transform_policy<E>(
        &self,
        node: Node<'_, '_>,
    ) -> Result<crate::policy::TransformAdmission<'_>, ReplayError<E>> {
        let processing = ReplayError::Processing;
        let allowed = self.session.context.policy.transforms.admission();
        let maximum = self
            .session
            .context
            .policy
            .resources
            .max_transforms_per_reference;
        let mut transform_count = 0;
        self.work
            .charge_work(node.children().len() as u64)
            .map_err(|error| processing(error.into()))?;
        for transforms in node
            .children()
            .filter(|child| child.has_tag_name((XMLDSIG_NS, "Transforms")))
        {
            self.validate_transform_container(transforms, allowed, maximum, &mut transform_count)?;
        }
        Ok(allowed)
    }

    /// Admit every `Transform` of one transforms container under the
    /// operation's transform permission and per-instruction count.
    fn validate_transform_container<E>(
        &self,
        transforms: Node<'_, '_>,
        allowed: crate::policy::TransformAdmission<'_>,
        maximum: usize,
        transform_count: &mut usize,
    ) -> Result<(), ReplayError<E>> {
        let processing = ReplayError::Processing;
        {
            self.work
                .charge_work(transforms.children().len() as u64)
                .map_err(|error| processing(error.into()))?;
            for transform in transforms.children().filter(Node::is_element) {
                self.work
                    .charge_work(1)
                    .map_err(|error| processing(error.into()))?;
                *transform_count += 1;
                if *transform_count > maximum {
                    return Err(processing(
                        crate::policy::PolicyViolation::ResourceLimit {
                            resource: crate::policy::resource_name::REFERENCE_TRANSFORMS,
                            maximum,
                            actual: *transform_count,
                        }
                        .into(),
                    ));
                }
                self.work
                    .charge_work(transform.attributes().len() as u64)
                    .map_err(|error| processing(error.into()))?;
                if let Some(algorithm) = transform.attribute("Algorithm") {
                    self.work
                        .charge_work(algorithm.len() as u64)
                        .map_err(|error| processing(error.into()))?;
                    enforce_current_transform_allowed(allowed, algorithm, self.work)
                        .map_err(processing)?;
                }
            }
        }
        Ok(())
    }

    /// Dereference `uri` from `owner` and run the `XMLDSig` `Transform`
    /// children of `transforms`, a `Transforms` element in the namespace the
    /// instruction's own format declares it in, over it, as the reference
    /// processing model does (`XMLDSig` 1.1 §4.4.3.2); a node-set result is
    /// canonicalized with the implicit Canonical XML 1.0. This serves an
    /// instruction outside `SignedInfo`, such as a TS 101 903 V1.1.1
    /// `HashDataInfo`, whose output another signer stamped: the replay
    /// authenticates nothing by itself.
    ///
    /// # Errors
    /// Returns a processing error for a foreign or stale identity, a URI or
    /// transform the operation's policy refuses, reentrancy, or resource
    /// refusal. Preserves receiver errors separately.
    pub fn replay_transforms<E>(
        &self,
        owner: NodeIdentity,
        uri: &str,
        transforms: Option<(NodeIdentity, &str)>,
        receiver: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<ReplayOutcome, ReplayError<E>> {
        let processing = ReplayError::Processing;
        self.work
            .charge_work(1)
            .map_err(|error| processing(error.into()))?;
        if self.session.replay_active.get() {
            return Err(processing(DsigError::InvalidRequest {
                reason: "reentrant replay would reset the active transform chain",
            }));
        }
        let view = self.session.view;
        let node = view
            .resolve_node(owner)
            .map_err(|error| processing(error.into()))?;
        let policy = &self.session.context.policy;
        if !policy.uris.references.allows_written(uri) {
            return Err(processing(
                crate::policy::PolicyViolation::Uri {
                    operation: "transform replay",
                    reason: "URI class is not permitted",
                }
                .into(),
            ));
        }
        let allowed = policy.transforms.admission();
        let container = transforms
            .map(|(identity, namespace)| view.resolve_node(identity).map(|node| (node, namespace)))
            .transpose()
            .map_err(|error| processing(error.into()))?;
        let scratch = crate::c14n::scratch::Accounted(self.work);
        let parsed = if let Some((container, namespace)) = container {
            let maximum = self
                .session
                .context
                .policy
                .resources
                .max_transforms_per_reference;
            self.validate_transform_container(container, allowed, maximum, &mut 0)?;
            // The replay names its input by `uri`, whatever the element
            // around the container names.
            super::super::transforms::parse_reference_transforms_over(
                container,
                namespace,
                &mut self.session.budgets.xpath_parse.borrow_mut(),
                &scratch,
                Some(uri),
            )
            .map_err(|error| replay_parse_failure(error.into()))?
        } else {
            use crate::c14n::scratch::Scratch as _;
            scratch.values()
        };
        if transform_chain_uses_implicit_c14n(
            super::super::uri::dereferences_to_octets(uri),
            &parsed,
        ) {
            enforce_transform_allowed(allowed, DEFAULT_IMPLICIT_C14N_URI).map_err(processing)?;
        }
        let budget = &self.session.budgets.transforms;
        let Some(data) = self.session.resolver.replay_input_from_with_budget(
            uri,
            node,
            budget.node_set_materialization(),
            budget.xml_base_resolution(),
            &scratch,
        )?
        else {
            return Ok(ReplayOutcome::Unavailable(ExternalResourceUnavailable {
                reference: owner,
            }));
        };
        // XMLDSig 1.1 §6.6.4: an enveloped-signature transform removes the
        // Signature that contains it, here the one around its Transforms.
        let enveloped_signature = super::super::transforms::enveloped_signature_for_reference(
            container.map_or(node, |(container, _)| container),
            &parsed,
            || {
                self.work
                    .charge_work(1)
                    .map_err(|error| processing(error.into()))
            },
        )?;
        // Cleared on every exit, a panicking receiver's included, so a caller
        // that catches the panic can replay again.
        let _active = ActiveReplay::start(&self.session.replay_active);
        replayed(
            super::super::transforms::replay_reference_transforms(
                node,
                enveloped_signature,
                data,
                &parsed,
                &super::super::transforms::ReplayExecution {
                    options: self.session.replay_options(),
                    budget,
                    work: self.work,
                },
                ReplayTerminal {
                    work: self.work,
                    receiver,
                    timestamp: None,
                    error: core::marker::PhantomData,
                },
            ),
            owner,
        )
    }

    fn replay_instruction<E>(
        &self,
        descriptor: &AuthenticatedReference<'_>,
        mode: ReplayMode,
        receiver: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<ReplayOutcome, ReplayError<E>> {
        let processing = ReplayError::Processing;
        let node = self
            .session
            .view
            .resolve_node(descriptor.identity)
            .map_err(|error| processing(error.into()))?;
        let uri = descriptor.uri.ok_or_else(|| {
            processing(DsigError::Reference(ReferenceProcessingError::MissingUri))
        })?;
        if !self
            .session
            .context
            .policy
            .uris
            .references
            .allows_written(uri)
        {
            return Err(processing(
                crate::policy::PolicyViolation::Uri {
                    operation: "reference replay",
                    reason: "reference URI class is not permitted",
                }
                .into(),
            ));
        }
        let allowed = self.validate_replay_transform_policy::<E>(node)?;
        let transforms = super::super::parse::parse_replay_transforms(
            node,
            &mut self.session.budgets.xpath_parse.borrow_mut(),
            &crate::c14n::scratch::Accounted(self.work),
        )
        .map_err(replay_parse_failure)?;
        if matches!(mode, ReplayMode::ReferenceOutput)
            && transform_chain_uses_implicit_c14n(
                super::super::uri::dereferences_to_octets(uri),
                &transforms,
            )
        {
            enforce_transform_allowed(allowed, DEFAULT_IMPLICIT_C14N_URI).map_err(processing)?;
        }
        let timestamp = match mode {
            ReplayMode::ReferenceOutput => None,
            ReplayMode::Timestamp(method) => {
                Some(self.session.timestamp_method(method, allowed, self.work)?)
            }
        };
        let budget = &self.session.budgets.transforms;
        let Some(data) = self.session.resolver.replay_input_from_with_budget(
            uri,
            node,
            budget.node_set_materialization(),
            budget.xml_base_resolution(),
            &crate::c14n::scratch::Accounted(self.work),
        )?
        else {
            return Ok(ReplayOutcome::Unavailable(ExternalResourceUnavailable {
                reference: descriptor.identity,
            }));
        };
        let enveloped_signature =
            super::super::transforms::enveloped_signature_for_reference(node, &transforms, || {
                self.work
                    .charge_work(1)
                    .map_err(|error| processing(error.into()))
            })?;
        replayed(
            super::super::transforms::replay_reference_transforms(
                node,
                enveloped_signature,
                data,
                &transforms,
                &super::super::transforms::ReplayExecution {
                    options: self.session.replay_options(),
                    budget,
                    work: self.work,
                },
                ReplayTerminal {
                    work: self.work,
                    receiver,
                    timestamp,
                    error: core::marker::PhantomData,
                },
            ),
            descriptor.identity,
        )
    }
}
