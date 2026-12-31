//! What a signature refers to, by its authenticated references.

use structured_asn1::memory::{Memory, MemoryError, OwnedText, OwnedVec, Work};
use xml_sec::document::NodeIdentity;
use xml_sec::xmldsig::{
    AuthenticatedReference, CatalogueError, DsigStatus, FailureReason, ReferenceCoverage,
    ReferenceLocation, ReferenceParent, ReferenceResult, VerifiedSession,
};

use super::validate::incomplete;
use crate::{Coverage, Covered, Error, Object, ObjectState};

/// The `Type` of the reference to the signature's own properties: that of ETSI
/// EN 319 132-1 V1.3.1 §4.4.2, and those of ETSI TS 101 903 V1.1.1 and V1.2.2
/// §6.3.1.
const SIGNED_PROPERTIES: [&str; 3] = [
    "http://uri.etsi.org/01903#SignedProperties",
    "http://uri.etsi.org/01903/v1.1.1#SignedProperties",
    "http://uri.etsi.org/01903/v1.2.2#SignedProperties",
];

/// The vocabularies that define signed properties: those of ETSI TS 101 903
/// V1.1.1 and V1.2.2, and the one EN 319 132-1 V1.3.1 §4.2 keeps.
const XADES_NAMESPACES: [&str; 3] = [
    "http://uri.etsi.org/01903/v1.1.1#",
    "http://uri.etsi.org/01903/v1.2.2#",
    "http://uri.etsi.org/01903/v1.3.2#",
];

/// Every object `signature` refers to but its own properties, in the order of
/// its references and those of the manifests the policy processes.
pub(crate) fn of<W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
) -> Result<OwnedVec<Covered>, Error> {
    let work = session.execution();
    let mut covered = work.memory().vector();
    let selected = session.select_signature(signature).map_err(incomplete)?;
    selected
        .visit_authenticated_references(|reference| {
            if is_own_properties(session, signature, &reference) {
                return Ok(());
            }
            covered.try_push(Covered {
                object: object(session, &reference)?,
                coverage: coverage(reference.result),
                state: state(reference.result),
            })
        })
        .map_err(|error| match error {
            CatalogueError::Processing(error) => incomplete(error),
            CatalogueError::Visitor(refusal) => Error::Resource(refusal),
        })?;
    Ok(covered)
}

/// The type is a claim of the document, so it hides a reference only while the
/// target is not known to be something else: a known one has to be the
/// `Object/QualifyingProperties/SignedProperties` of `signature` itself.
fn is_own_properties<W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    reference: &AuthenticatedReference<'_>,
) -> bool {
    let kind = reference.reference_type;
    if !kind.is_some_and(|kind| SIGNED_PROPERTIES.contains(&kind)) {
        return false;
    }
    let view = session.view();
    match reference.location {
        ReferenceLocation::SameDocument(target) => {
            let (Ok(node), Ok(owner)) = (
                view.node_of_identity(target),
                view.node_of_identity(signature),
            ) else {
                return false;
            };
            // Named by the element alone, application data of the same name
            // and depth would be left out as the signature's properties.
            let namespace = node.tag_name().namespace();
            let mut path = node.ancestors();
            let mut held = |name, namespace| {
                path.next().is_some_and(|element| {
                    element.tag_name().name() == name && element.tag_name().namespace() == namespace
                })
            };
            namespace.is_some_and(|uri| XADES_NAMESPACES.contains(&uri))
                && held("SignedProperties", namespace)
                && held("QualifyingProperties", namespace)
                && held("Object", owner.tag_name().namespace())
                && path.next() == Some(owner)
        }
        ReferenceLocation::Detached(_) => false,
        // `SignedInfo` is what refers to the properties (EN 319 132-1 V1.3.1
        // §4.4.2). A `Manifest` entry that was not processed stays reported.
        ReferenceLocation::Unchecked => matches!(reference.parent, ReferenceParent::SignedInfo(_)),
    }
}

fn object<W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
    reference: &AuthenticatedReference<'_>,
) -> Result<Object, MemoryError> {
    let memory: &Memory = session.execution().memory();
    let named = |name| OwnedText::try_from_str(name, memory);
    let uri = reference.uri.unwrap_or_default();
    if let ReferenceLocation::SameDocument(target) = reference.location {
        let view = session.view();
        if target == view.root() || target == view.root_element() {
            return Ok(Object::Document);
        }
        let id = view
            .node_of_identity(target)
            .ok()
            .and_then(|node| node.attribute("Id"));
        return match id.or_else(|| bare_name(uri)) {
            Some(id) => Ok(Object::Part(named(id)?)),
            None => Ok(Object::UnnamedPart),
        };
    }
    match uri.strip_prefix('#') {
        Some(_) => match bare_name(uri) {
            Some(id) => Ok(Object::Part(named(id)?)),
            None => Ok(Object::UnnamedPart),
        },
        None if reference.uri == Some("") => Ok(Object::Document),
        None => Ok(Object::Detached(named(uri)?)),
    }
}

/// The identifier of a same-document `uri` that is no `XPointer` expression.
fn bare_name(uri: &str) -> Option<&str> {
    uri.strip_prefix('#')
        .filter(|name| !name.is_empty() && !name.contains('('))
}

fn coverage(result: Option<&ReferenceResult>) -> Coverage {
    match result.map(|result| result.coverage) {
        Some(ReferenceCoverage::ElementContent) => Coverage::Whole,
        Some(ReferenceCoverage::EnvelopedElementContent) => Coverage::WithoutSignature,
        _ => Coverage::Transformed,
    }
}

fn state(result: Option<&ReferenceResult>) -> ObjectState {
    match result.map(|result| result.status) {
        Some(DsigStatus::Valid) => ObjectState::Intact,
        Some(DsigStatus::Invalid(FailureReason::ReferenceDigestMismatch { .. })) => {
            ObjectState::Changed
        }
        Some(DsigStatus::Invalid(FailureReason::ReferenceUnavailable { .. })) => {
            ObjectState::Missing
        }
        Some(DsigStatus::Invalid(_)) => ObjectState::Refused,
        _ => ObjectState::Unchecked,
    }
}
