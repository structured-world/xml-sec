//! The external key material a verification needs before it can check the
//! signature value, listed by the verification's own reading of `KeyInfo`.

use super::capture::VerificationCapture;
use super::{
    DocumentView, DsigError, ManifestVerification, OperationExecutionContext,
    PreparedVerificationSignature, SignatureVerificationPipelineError, SourceOrigin,
    TransformExecutionBudget, VerificationOperationBudgets, VerifyContext,
    compile_verification_operation_plan, materialize_verification_hints,
    prepare_verification_signature, selected_signature, verification_resolver,
};
use crate::XmlDocument;
use crate::xmldsig::external::ExternalResource;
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
    /// the next call. The signature's `Reference`s are never listed: they are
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
        document
            .with_view(|view| list_key_resources(view, self, &mut operation))
            .map_err(Into::into)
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
        .list_unavailable = true;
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
    let mut listed = Vec::with_capacity(attributed.len());
    for (node, through_retrieved, kind, key) in attributed {
        let element = document
            .get_node(node)
            .map(|node| view.node_identity(node))
            .ok_or(SignatureVerificationPipelineError::InvalidStructure {
                reason: "an unavailable key resource names no element of the document",
            })?;
        listed.push(ExternalResource {
            kind,
            element,
            through_retrieved,
            key,
        });
    }
    Ok(listed)
}
