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
            let state = state(reference.result);
            let compared = matches!(state, ObjectState::Intact | ObjectState::Changed);
            covered.try_push(Covered {
                object: object(session, &reference)?,
                coverage: reference
                    .result
                    .filter(|_| compared)
                    .map(|result| coverage(result.coverage)),
                state,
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
    let work = session.execution();
    let memory: &Memory = work.memory();
    let named = |name: Option<&str>| {
        name.map(|name| OwnedText::try_from_str(name, memory))
            .transpose()
    };
    let target = match reference.location {
        ReferenceLocation::SameDocument(target) => target,
        ReferenceLocation::Detached(_) => {
            let name = reference.uri.unwrap_or_default();
            return Ok(Object::Detached(OwnedText::try_from_str(name, memory)?));
        }
        // How the reference is written does not tell what it would have
        // resolved to.
        ReferenceLocation::Unchecked => return Ok(Object::Unresolved(named(reference.uri)?)),
    };
    let view = session.view();
    if target == view.root() || target == view.root_element() {
        return Ok(Object::Document);
    }
    // An identity of another generation names nothing in this document.
    let Ok(node) = view.node_of_identity(target) else {
        return Ok(Object::Unresolved(named(reference.uri)?));
    };
    let mut position = 0;
    for other in node.document().descendants() {
        work.charge_work(1)?;
        position += usize::from(other.is_element());
        if other == node {
            break;
        }
    }
    // The name the signature resolved comes first: which attribute is an
    // identifier is for the document and the policy to say.
    let id = reference.uri.and_then(bare_name);
    Ok(Object::Part {
        id: named(id.or_else(|| node.attribute("Id")))?,
        position,
    })
}

/// The identifier of a same-document `uri` that is no `XPointer` expression.
fn bare_name(uri: &str) -> Option<&str> {
    uri.strip_prefix('#')
        .filter(|name| !name.is_empty() && !name.contains('('))
}

fn coverage(proven: ReferenceCoverage) -> Coverage {
    match proven {
        ReferenceCoverage::ElementContent => Coverage::Whole,
        ReferenceCoverage::EnvelopedElementContent => Coverage::WithoutSignature,
        // `TransformedData`, and no more is known of what is added later.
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
