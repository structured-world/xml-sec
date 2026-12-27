//! The external data a signing digests, listed from the template's own
//! `Reference`s under the operation's selection and policy.

use super::{
    BTreeMap, ExternalResourceContext, SignContext, SigningError, SigningReferenceRequest,
    XmlDocument, collect_signing_reference_inputs, generated_c14n_edits, signing_reference_origin,
    signing_signature_index,
};
use crate::xmldsig::external::{ExternalResource, ExternalResourceKind, keep_first_of_each_key};

impl SignContext<'_> {
    /// The external data signing `document` digests that the caller has not
    /// supplied: the external `Reference`s of the selected template's
    /// `SignedInfo`, and of its `Manifest`s when the policy processes them,
    /// under this context's template selection, policy and supplied
    /// resources.
    ///
    /// The caller fetches them itself and passes their bytes with
    /// [`Self::external_resources`]. Each is keyed by its URI resolved against
    /// the XML Base its `Reference` inherits, the key signing looks it up by.
    /// A resource several `Reference`s name is listed once, on the first of
    /// them; signing digests it for each.
    ///
    /// # Errors
    /// The refusal signing would report before digesting: an invalid policy,
    /// a document outside it, a missing or ambiguous template, a method, URI
    /// class or transform the policy refuses, a fragment selecting inside an
    /// external resource, or an exhausted budget.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::XmlDocument;
    /// use xml_sec::policy::SigningPolicy;
    /// use xml_sec::xmldsig::{ExternalResourceKind, SignContext, UriTypeSet};
    ///
    /// let template = concat!(
    ///     r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
    ///     r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
    ///     r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
    ///     r#"<Reference URI="report.pdf"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
    ///     r#"<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"#
    /// );
    /// let mut policy = SigningPolicy::default();
    /// policy.uris.references = UriTypeSet::ALL;
    /// let document = XmlDocument::parse(template)?;
    /// // The signer may list what it needs before choosing its key.
    /// let needed = SignContext::without_key()
    ///     .policy(policy)
    ///     .needed_resources(&document)?;
    /// assert_eq!(needed.len(), 1);
    /// assert_eq!(needed[0].kind, ExternalResourceKind::Reference);
    /// assert_eq!(needed[0].key, "report.pdf");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn needed_resources(
        &self,
        document: &XmlDocument,
    ) -> Result<Vec<ExternalResource>, SigningError> {
        self.validate_owned_document_input(document)?;
        let mut budgets = self.operation_budgets();
        let target_signature = document.with_view(|view| {
            signing_signature_index(
                view,
                self.start_node_id,
                self.id_attributes,
                self.template_selection,
            )
        })?;
        self.signing_template_algorithm(document, target_signature, &budgets.transforms)?;
        // Listing is the request scope's resource boundary: an external
        // `Reference` is admitted for listing, not refused for want of bytes.
        let none = BTreeMap::new();
        let external = ExternalResourceContext::new(
            Some(self.external_resources.unwrap_or(&none)),
            self.policy.resources.max_external_resource_bytes,
            self.policy.resources.max_external_resource_total_bytes,
        )
        .with_reference_locations(self.policy.uris.references)
        .with_plain_path_reading(self.plain_path_reading);
        // The canonicalization signing generates for a chain left as a node
        // set is admitted as signing admits it, before anything is fetched,
        // and ends the chains checked here as it ends those signing checks.
        let generated = generated_c14n_edits(
            document,
            target_signature,
            (&self.policy, budgets.xpath_parse.admitted_callers()),
            true,
        )?
        .iter()
        .map(|edit| edit.digest_value)
        .collect::<Vec<_>>();
        let request = SigningReferenceRequest {
            target_signature,
            id_attributes: self.id_attributes,
            external_resources: &external,
            generated: &generated,
            streamed: &[],
            speculative: false,
            provider: self.provider,
        };
        let inputs =
            collect_signing_reference_inputs(document, &self.policy, &mut budgets, request)?;
        document.with_view(|view| {
            let doc = view.document();
            let resolver = external
                .bind(
                    doc,
                    self.id_attributes,
                    self.policy.transforms.same_document_id_semantics,
                )
                .with_external_resource_fragments(
                    self.policy.transforms.external_resource_fragments,
                );
            let mut listed = Vec::new();
            for reference in inputs.signed_info.iter().chain(&inputs.manifests) {
                let origin = signing_reference_origin(doc, reference)?;
                let missing = resolver
                    .missing_external_from(
                        &reference.uri,
                        origin,
                        budgets.transforms.xml_base_resolution(),
                    )
                    .map_err(super::SigningDigestError::from)?;
                if let Some(key) = missing {
                    listed.push((origin, key));
                }
            }
            // Arena ids follow document order.
            listed.sort_by_key(|(origin, _)| origin.id());
            keep_first_of_each_key(&mut listed, |(_, key)| key);
            Ok(listed
                .into_iter()
                .map(|(origin, key)| {
                    ExternalResource::named_by(
                        ExternalResourceKind::Reference,
                        origin,
                        view.node_identity(origin),
                        false,
                        key,
                    )
                })
                .collect())
        })
    }
}
