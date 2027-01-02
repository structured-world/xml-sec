//! ETSI TS 119 612 trusted-list signature facts from the verified session.

use crate::{Document, Error, Snapshot};
use core::convert::Infallible;
use structured_asn1::memory::Work;
use structured_pkix::Certificate;
use structured_xades::trusted_list::profile::{DocumentRoot, KeyInfoValue, ProfileXml};
use structured_xades::trusted_list::{AuthenticatedXml, Coverage};
use xml_sec::document::NodeIdentity;
use xml_sec::xmldsig::extension::{self, NodeView};
use xml_sec::xmldsig::{
    CatalogueError, DsigStatus, KeyInfoEntryComparison, ReferenceCoverage, ReferenceLocation,
    ReferenceParent,
};

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const DS11: &str = "http://www.w3.org/2009/xmldsig11#";

/// The written `KeyInfo` entries TS 119 612 V2.4.1 B.1.1 relates to the
/// operator's certificate: certificates, SKIs and key values. Issuer, subject
/// and digest selectors and CRLs hold no key or SKI value.
fn names_key_or_ski(namespace: Option<&str>, local_name: &str) -> bool {
    matches!(
        (namespace, local_name),
        (Some(DS), "X509Certificate" | "X509SKI" | "KeyValue") | (Some(DS11), "DEREncodedKeyValue")
    )
}

impl<W: Work> Document<'_, '_, '_, '_, W> {
    /// Whether `node` is a `ds:Reference` of the `ds:SignedInfo` of
    /// `signature`, read from the document alone.
    fn is_signed_info_reference<Q: Work>(
        &self,
        signature: NodeIdentity,
        node: NodeIdentity,
        execution: &Q,
    ) -> Result<bool, Error> {
        let named = |node, expected: &str| {
            extension::inspect_node(self.session.view(), node, execution, |view| {
                matches!(
                    view,
                    NodeView::Element {
                        namespace: Some(DS),
                        local_name,
                    } if local_name == expected
                )
            })
        };
        if !named(node, "Reference")? {
            return Ok(false);
        }
        let Some(signed_info) = self.parent(node, execution)? else {
            return Ok(false);
        };
        Ok(named(signed_info, "SignedInfo")?
            && self.parent(signed_info, execution)? == Some(signature))
    }

    /// The Signature whose `KeyInfo` holds `node`: its nearest `ds:Signature`
    /// ancestor, which the session checks is authenticated.
    fn owning_signature<Q: Work>(
        &self,
        node: NodeIdentity,
        execution: &Q,
    ) -> Result<NodeIdentity, Error> {
        let mut current = node;
        while let Some(parent) = self.parent(current, execution)? {
            let signature =
                extension::inspect_node(self.session.view(), parent, execution, |view| {
                    matches!(
                        view,
                        NodeView::Element {
                            namespace: Some(DS),
                            local_name: "Signature",
                        }
                    )
                })?;
            if signature {
                return Ok(parent);
            }
            current = parent;
        }
        Err(Error::UnknownSignature)
    }
}

impl<W: Work> AuthenticatedXml for Document<'_, '_, '_, '_, W> {
    /// What the signature of [`Document::with_list_signature`] covers of
    /// `root`: the references of a valid signature that resolve to it alone.
    fn trusted_list_coverage<Q: Work>(
        &self,
        snapshot: Snapshot,
        root: NodeIdentity,
        execution: &Q,
    ) -> Result<Coverage<NodeIdentity>, Error> {
        self.check(snapshot)?;
        let Some(signature) = self.list_signature else {
            return Ok(Coverage::Uncovered);
        };
        let valid = self
            .outcome(signature, execution)?
            .is_some_and(|result| matches!(result.status, DsigStatus::Valid));
        if !valid {
            return Ok(Coverage::Uncovered);
        }
        let view = self.session.view();
        let mut found = Coverage::Uncovered;
        self.session
            .with_query(signature, execution, |selected| {
                selected.visit_authenticated_references(|reference| {
                    // A Manifest entry is no promise of SignedInfo, and a
                    // reference to the document node covers its root element.
                    let covers = matches!(reference.parent, ReferenceParent::SignedInfo(_))
                        && matches!(
                            reference.location,
                            ReferenceLocation::SameDocument(target)
                                if target == root
                                    || (target == view.root() && root == view.root_element())
                        );
                    if let Some(result) = reference.result.filter(|_| covers) {
                        found = match result.coverage {
                            ReferenceCoverage::ElementContent => Coverage::Complete,
                            ReferenceCoverage::EnvelopedElementContent
                                if !matches!(found, Coverage::Complete) =>
                            {
                                Coverage::Enveloped(signature)
                            }
                            _ => found,
                        };
                    }
                    Ok::<_, Infallible>(())
                })
            })
            .map_err(|error| match error {
                CatalogueError::Processing(error)
                | CatalogueError::Visitor(CatalogueError::Processing(error)) => error,
                CatalogueError::Visitor(CatalogueError::Visitor(never)) => match never {},
            })?;
        Ok(found)
    }
}

impl<W: Work> ProfileXml for Document<'_, '_, '_, '_, W> {
    fn document_root<Q: Work>(
        &self,
        snapshot: Snapshot,
        execution: &Q,
    ) -> Result<DocumentRoot<NodeIdentity>, Error> {
        self.check(snapshot)?;
        execution.charge_work(1)?;
        let view = self.session.view();
        Ok(DocumentRoot {
            document: view.root(),
            element: view.root_element(),
        })
    }

    fn enveloped_coverage<Q: Work>(
        &self,
        snapshot: Snapshot,
        signature: NodeIdentity,
        reference: NodeIdentity,
        execution: &Q,
    ) -> Result<bool, Error> {
        self.check(snapshot)?;
        let Some(result) = self.outcome(signature, execution)? else {
            // A processing error left no coverage to report, but only this
            // signature's own Reference reads as uncovered.
            return if self.is_signed_info_reference(signature, reference, execution)? {
                Ok(false)
            } else {
                Err(Error::ForeignReference)
            };
        };
        for verified in &result.signed_info_references {
            execution.charge_work(1)?;
            if verified.reference_identity == Some(reference) {
                // The core proves element-content coverage only for a chain of
                // at most an enveloped-signature transform then one C14N; the
                // enveloped form excludes exactly the owning Signature and
                // comments, and plain element content excludes nothing.
                return Ok(matches!(
                    verified.coverage,
                    ReferenceCoverage::EnvelopedElementContent | ReferenceCoverage::ElementContent
                ));
            }
        }
        Err(Error::ForeignReference)
    }

    fn key_info_value<Q: Work>(
        &self,
        snapshot: Snapshot,
        node: NodeIdentity,
        certificate: &Certificate<'_>,
        execution: &Q,
    ) -> Result<KeyInfoValue, Error> {
        self.check(snapshot)?;
        let related =
            extension::inspect_node(self.session.view(), node, execution, |view| match view {
                NodeView::Element {
                    namespace,
                    local_name,
                } => names_key_or_ski(namespace, local_name),
                NodeView::Text(_) | NodeView::Other => false,
            })?;
        if !related {
            return Ok(KeyInfoValue::Unrelated);
        }
        let signature = self.owning_signature(node, execution)?;
        Ok(
            match self
                .session
                .compare_key_info_entry_in(signature, node, certificate, execution)?
            {
                KeyInfoEntryComparison::Matches => KeyInfoValue::Matches,
                KeyInfoEntryComparison::Mismatch => KeyInfoValue::Mismatch,
                KeyInfoEntryComparison::Unrelated => KeyInfoValue::Unrelated,
                // An answer this adapter does not know proves no agreement.
                KeyInfoEntryComparison::Unchecked | _ => KeyInfoValue::Unchecked,
            },
        )
    }
}
