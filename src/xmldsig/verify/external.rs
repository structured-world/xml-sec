//! The external key material a verification needs before it can check the
//! signature value, listed by the verification's own reading of `KeyInfo`.

use super::capture::VerificationCapture;
use super::{
    DocumentView, DsigError, ManifestVerification, MissingKeyDocument, OperationExecutionContext,
    PreparedVerificationSignature, SignatureVerificationPipelineError, SourceOrigin,
    TransformExecutionBudget, VerificationOperationBudgets, VerifyContext,
    compile_verification_operation_plan, materialize_verification_hints,
    prepare_verification_signature, selected_signature, verification_resolver,
};
use crate::XmlDocument;
use crate::xmldsig::external::{ExternalResource, keep_first_of_each_key};
use alloc::vec::Vec;

/// A capture that tracks each `KeyInfo` source's element, so a missing
/// resource is attributed to the instruction that names it.
struct Listing;

impl VerificationCapture for Listing {
    const RETAINS_KEY_INFO: bool = true;
}

impl VerifyContext<'_> {
    /// The external key material this verification would read from
    /// `document` before checking the signature value: the external
    /// `RetrievalMethod` and `dsig11:KeyInfoReference` resources of the
    /// selected signature's `KeyInfo` that the caller has not supplied, under
    /// this context's selection, key source and policy.
    ///
    /// The caller fetches them itself and passes their bytes with
    /// [`Self::external_resources`]; a supplied external `KeyInfo` document is
    /// read as verification reads it, so what it names in turn is listed by
    /// the next call. A resource several elements name is listed once, on the
    /// first of them. The signature's `Reference`s are never listed: they are
    /// read only after the signature value verified
    /// ([`Self::lazy_external_resources`], [`super::VerifiedSession::pending_detached`]).
    /// A context with its own key reads no `KeyInfo` and lists nothing.
    ///
    /// # Errors
    /// The refusal verification would report before reading key material:
    /// an invalid policy, a document outside it, a missing or ambiguous
    /// signature, a URI class or key source the policy refuses, or an
    /// exhausted budget.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::XmlDocument;
    /// use xml_sec::policy::VerificationPolicy;
    /// use xml_sec::xmldsig::{ExternalResourceKind, UriTypeSet, VerifyContext};
    ///
    /// let xml = concat!(
    ///     r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
    ///     r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
    ///     r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
    ///     r#"<Reference URI=""><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
    ///     r#"<DigestValue>AAAA</DigestValue></Reference></SignedInfo>"#,
    ///     r#"<SignatureValue>AAAA</SignatureValue><KeyInfo>"#,
    ///     r#"<RetrievalMethod Type="http://www.w3.org/2000/09/xmldsig#rawX509Certificate" URI="leaf.der"/>"#,
    ///     r#"</KeyInfo></Signature>"#
    /// );
    /// let mut policy = VerificationPolicy::default();
    /// policy.uris.retrieval_methods = UriTypeSet::ALL;
    /// let document = XmlDocument::parse(xml)?;
    /// let needed = VerifyContext::new().policy(policy).key_resources(&document)?;
    /// assert_eq!(needed.len(), 1);
    /// assert_eq!(needed[0].kind, ExternalResourceKind::RetrievalMethod);
    /// assert_eq!(needed[0].key, "leaf.der");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn key_resources(
        &self,
        document: &XmlDocument,
    ) -> Result<Vec<ExternalResource>, DsigError> {
        document.validate_operation_policy(self.policy.xml, &self.policy.resources)?;
        let budgets = self.operation_budgets(
            TransformExecutionBudget::from_resources(&self.policy.resources)
                .with_xml_backend(self.xml_backend),
        );
        let mut operation = OperationExecutionContext::new(
            &*self.policy,
            &budgets,
            Some((document.identity(), document.generation())),
        );
        document.with_view(|view| list_key_resources(view, self, &mut operation))
    }

    /// The keys under which this verification could look up external data
    /// for the signature it selects in `document`: each external `Reference`
    /// URI of that signature's `SignedInfo` and, when the policy processes
    /// Manifests, of every `Manifest` its ID-based same-document references
    /// reach (followed through nested Manifests), resolved as
    /// [`super::super::uri::UriReferenceResolver::external_resource_key`]
    /// resolves it. The `SignedInfo` references are resolved first, so a
    /// Manifest never displaces one of them. The list may name a resource
    /// verification never reads (a Manifest that fails authentication). Nothing is
    /// fetched, and the data is still read only after the signature value
    /// verified, so a caller lists these keys in a
    /// [`super::super::uri::LazyExternalResources`] set whose source reads on
    /// demand. Other signatures' `SignedInfo` and application data are not
    /// read, and a URI whose key cannot be resolved is left out: verification
    /// reports that Reference's failure itself.
    ///
    /// # Errors
    /// An invalid policy, a document outside it, or a missing or ambiguous
    /// signature.
    pub fn reference_resource_keys(
        &self,
        document: &XmlDocument,
    ) -> Result<Vec<alloc::string::String>, DsigError> {
        document.validate_operation_policy(self.policy.xml, &self.policy.resources)?;
        self.policy.validate()?;
        document.with_view(|view| {
            let resolver = verification_resolver(view, self);
            let signature = selected_signature(view, self, &resolver)?;
            Ok(reachable_reference_keys(
                signature,
                &resolver,
                (&self.policy, self.caller_transforms),
            ))
        })
    }
}

/// The external reference keys of [`VerifyContext::reference_resource_keys`].
///
/// The selected signature's `SignedInfo` references are resolved first, as
/// verification resolves them before any Manifest, so a Manifest never
/// spends the allowance they need. Manifests are followed only when the
/// policy processes them, and only through ID-based same-document targets,
/// the references that can authenticate one: the regions start at those
/// targets and grow by each such target a Manifest reference names.
///
/// Every node is visited at most once: a region inside a scanned one is
/// skipped (its ancestors are checked, at most the document's depth), and a
/// walk does not descend into a region already scanned. Every key shares one
/// XML Base budget under the policy's cumulative limits, so the key material
/// kept is bounded, and each key is kept once.
fn reachable_reference_keys<'a>(
    signature: crate::xml::dom::Node<'a, 'a>,
    resolver: &crate::xmldsig::uri::UriReferenceResolver<'a>,
    (policy, callers): (
        &crate::policy::VerificationPolicy,
        Option<&dyn crate::xmldsig::caller::CallerTransforms>,
    ),
) -> Vec<alloc::string::String> {
    let resources = &policy.resources;
    let budget = crate::c14n::xml_base::XmlBaseResolutionBudget::with_limits(
        resources.max_xml_base_components,
        resources.max_xml_base_resolution_bytes,
    );
    let mut regions = Vec::new();
    let mut keys = alloc::collections::BTreeSet::new();
    let signed_info = signature
        .children()
        .find(|child| child.has_tag_name((super::XMLDSIG_NS, "SignedInfo")));
    for reference in signed_info
        .into_iter()
        .flat_map(crate::xml::dom::Node::children)
    {
        if reference.has_tag_name((super::XMLDSIG_NS, "Reference")) {
            visit_reference(reference, resolver, &budget, (&mut keys, &mut regions));
        }
    }
    if policy.manifest_processing != crate::policy::ManifestProcessing::Process {
        return keys.into_iter().collect();
    }
    // The caller transforms are read once for the whole discovery, as for an
    // operation.
    let callers = callers.map_or_else(
        crate::xmldsig::transforms::AdmittedCallers::default,
        crate::xmldsig::transforms::AdmittedCallers::read,
    );
    let mut scanned = alloc::collections::BTreeSet::new();
    let mut stack = Vec::new();
    while let Some(region) = regions.pop() {
        let mut enclosing = Some(region);
        while let Some(node) = enclosing {
            if scanned.contains(&node.id()) {
                break;
            }
            enclosing = node.parent();
        }
        if enclosing.is_some() {
            continue;
        }
        scanned.insert(region.id());
        stack.push(region);
        while let Some(node) = stack.pop() {
            for child in node.children() {
                if !scanned.contains(&child.id()) {
                    stack.push(child);
                }
            }
            let manifest_reference = node.has_tag_name((super::XMLDSIG_NS, "Reference"))
                && node
                    .parent_element()
                    .is_some_and(|parent| parent.has_tag_name((super::XMLDSIG_NS, "Manifest")));
            if manifest_reference && manifest_reference_runs(node, &callers) {
                visit_reference(node, resolver, &budget, (&mut keys, &mut regions));
            }
        }
    }
    keys.into_iter().collect()
}

/// Whether verification dereferences the Manifest `Reference` element
/// `reference`: one with a transform this build cannot run is recorded
/// invalid without its URI being resolved, so it spends no allowance here.
/// Only the transforms' algorithms are read, against the native ones and the
/// discovery's `callers`; their parameters are not parsed.
fn manifest_reference_runs(
    reference: crate::xml::dom::Node<'_, '_>,
    callers: &crate::xmldsig::transforms::AdmittedCallers,
) -> bool {
    reference
        .children()
        .filter(|child| child.has_tag_name((super::XMLDSIG_NS, "Transforms")))
        .flat_map(crate::xml::dom::Node::children)
        .filter(|child| child.has_tag_name((super::XMLDSIG_NS, "Transform")))
        .all(|transform| {
            transform.attribute("Algorithm").is_none_or(|algorithm| {
                crate::xmldsig::transforms::runs_transform(algorithm, transform, callers)
            })
        })
}

/// Whether every `Transform` of the `Reference` element `reference` is a
/// canonicalization (none at all counts), the only chains that can
/// authenticate a Manifest.
fn canonicalizes_only(reference: crate::xml::dom::Node<'_, '_>) -> bool {
    reference
        .children()
        .filter(|child| child.has_tag_name((super::XMLDSIG_NS, "Transforms")))
        .flat_map(crate::xml::dom::Node::children)
        .filter(|child| child.has_tag_name((super::XMLDSIG_NS, "Transform")))
        .all(|transform| {
            transform
                .attribute("Algorithm")
                .is_some_and(|uri| crate::c14n::C14nAlgorithm::from_uri(uri).is_some())
        })
}

/// Records what the `Reference` element `reference` names: an external
/// resource's key, resolved under `budget` (left out when it cannot be),
/// or, for an ID-based same-document URI, its target as a region where an
/// authenticated Manifest may be. A whole-document URI (`""`,
/// `#xpointer(/)`) authenticates no Manifest and names no region.
fn visit_reference<'a>(
    reference: crate::xml::dom::Node<'a, 'a>,
    resolver: &crate::xmldsig::uri::UriReferenceResolver<'a>,
    budget: &crate::c14n::xml_base::XmlBaseResolutionBudget,
    (keys, regions): (
        &mut alloc::collections::BTreeSet<alloc::string::String>,
        &mut Vec<crate::xml::dom::Node<'a, 'a>>,
    ),
) {
    let Some(uri) = reference.attribute("URI") else {
        return;
    };
    if crate::xmldsig::uri::dereferences_in_document(uri) {
        // Only an ID-based reference whose transforms are all
        // canonicalizations can authenticate a Manifest (a filtering
        // transform may remove what it covers), so only such a target is a
        // region worth listing.
        if uri.is_empty() || uri.starts_with("#xpointer(/)") || !canonicalizes_only(reference) {
            return;
        }
        if let Some(target) = resolver
            .node_for_same_document_reference(uri)
            .ok()
            .flatten()
        {
            regions.push(target);
        }
        return;
    }
    if let Ok(key) =
        crate::xmldsig::uri::UriReferenceResolver::external_resource_key_in(reference, uri, budget)
    {
        keys.insert(key);
    }
}

/// Reads the selected signature's `KeyInfo` as verification does, up to the
/// point where it would choose a key, recording what it could not read.
fn list_key_resources(
    view: DocumentView<'_>,
    ctx: &VerifyContext<'_>,
    operation: &mut OperationExecutionContext<
        &crate::policy::VerificationPolicy,
        &VerificationOperationBudgets,
    >,
) -> Result<Vec<ExternalResource>, SignatureVerificationPipelineError> {
    ctx.policy.validate()?;
    ctx.policy.signature_constraints.require_targets(false)?;
    let resolver = verification_resolver(view, ctx);
    let signature_node = selected_signature(view, ctx, &resolver)?;
    let verification = ManifestVerification {
        context: ctx,
        capture: &Listing,
    };
    let PreparedVerificationSignature {
        children,
        mut key_info,
        mut key_info_origins,
        should_parse_key_info,
        ..
    } = prepare_verification_signature(view, signature_node, ctx.key, &verification, operation)?;
    // The plan refuses what verification refuses before any key work, its
    // reference URI classes included.
    compile_verification_operation_plan(operation, view, signature_node, &resolver)?;
    operation
        .budgets()
        .key_info_materialization
        .borrow_mut()
        .missing_documents = MissingKeyDocument::List;
    let outcome = materialize_verification_hints(
        children.key_info,
        ctx,
        operation.budgets(),
        &resolver,
        should_parse_key_info,
        &mut key_info,
        key_info_origins.as_mut(),
    )?;
    let document = view.document();
    let mut attributed = Vec::with_capacity(outcome.unavailable.len());
    for entry in outcome.unavailable {
        // Every source of this document is tracked, so each entry is
        // attributed by the instruction that asked for it.
        let (node, through_retrieved) = match entry.origin {
            Some(SourceOrigin::Element(node)) => (node, false),
            Some(SourceOrigin::Retrieved(node)) => (node, true),
            None => {
                return Err(SignatureVerificationPipelineError::InvalidStructure {
                    reason: "an unavailable key resource has no instruction",
                });
            }
        };
        attributed.push((node, through_retrieved, entry.kind, entry.key));
    }
    // Arena ids follow document order; the stable sort keeps the reading
    // order of the resources one instruction leads to.
    attributed.sort_by_key(|(node, ..)| *node);
    keep_first_of_each_key(&mut attributed, |(.., key)| key);
    let mut listed = Vec::with_capacity(attributed.len());
    for (node, through_retrieved, kind, key) in attributed {
        let node = document.get_node(node).ok_or(
            SignatureVerificationPipelineError::InvalidStructure {
                reason: "an unavailable key resource names no element of the document",
            },
        )?;
        listed.push(ExternalResource::named_by(
            kind,
            node,
            view.node_identity(node),
            through_retrieved,
            key,
        ));
    }
    Ok(listed)
}
