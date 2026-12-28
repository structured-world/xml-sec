//! The reading of the document, and the signature that comes of it.

use crate::document::{SplicedElement, XmlDocument, XmlDocumentError};
use crate::operation::OperationNodeId;
use crate::policy::{PolicyViolation, ResourcePolicy};
use crate::xmldsig::DigestOutput;
use crate::xmldsig::builder::SignatureBuilder;
use crate::xmldsig::mutation::XmlMutationError;
use crate::xmldsig::streamed::characters::ReadDocument;
use crate::xmldsig::streamed::copying::Copying;
use crate::xmldsig::streamed::enclosed::admit_enclosed;
use crate::xmldsig::streamed::error::StreamingError;
use crate::xmldsig::streamed::insertion::{Insertion, InsertionPlace};
use crate::xmldsig::streamed::operation::{Operation, held_signature};
use crate::xmldsig::streamed::part::{Digesting, ParsedReference, Part};
use crate::xmldsig::streamed::walk::{Occurrence, Positions, Target, Walk};
use crate::xmldsig::streamed::{
    NotStreamable, StreamedEdit, StreamedElement, StreamedInput, StreamedOutput, StreamedSigning,
};
use crate::xmldsig::transforms::{DigestRequest, RetainedCharge};
use crate::xmldsig::types::TransformError;

use super::super::{
    SerializeText, SignContext, SignedOutput, SigningDigestError, SigningError, SigningExecution,
    SigningOperationBudgets, SigningReferenceRequest, StreamedDigest,
    collect_signing_reference_inputs, generated_c14n_edits, holds_id, map_reference_digest_error,
    signature_index, signature_value_cycle, unavailable_start_node,
};

pub(super) fn sign<'s>(
    ctx: &'s SignContext<'_>,
    input: StreamedInput<'s>,
    builder: &SignatureBuilder,
    output: StreamedOutput<'s>,
) -> Result<StreamedSigning, SigningError> {
    let operation = Operation::new(
        ctx.provider,
        &ctx.policy.resources,
        ctx.policy.xml,
        ctx.xml_backend,
    )?;
    let mut budgets = ctx.operation_budgets();
    budgets.transforms = budgets.transforms.within_streaming(operation.work());
    let template = ctx.signature_template(builder, &mut budgets)?;
    let template = operation.held_document(template, &budgets.transforms)?;
    let parts = parts(ctx, &template, &mut budgets)?;

    let mut targets = targets(ctx, &parts, &budgets)?;
    let (read, place) = read(ctx, &operation, input, output, &mut targets, &budgets)?;
    let covered = digests(&parts, targets)?;

    let mut document = small_document(&operation, &place, template.as_xml(), &budgets, ctx)?;
    let signature = document.with_view(|view| {
        let root = view.document().root_element();
        signature_index(view.document(), held_signature(root, place.around))
    })?;
    let output = SmallDocument {
        operation: &operation,
        read: &read,
        place: &place,
    };
    let (signed, policy) = ctx.sign_template_at_index_with_budgets(
        &mut document,
        signature,
        &mut budgets,
        &covered.digests,
        &output,
    )?;
    let signature = signature_in(&signed, &place);
    let replacement = match &place.unclosed {
        Some(end_tag) => read.decoder.encode(&format!(">{signature}{end_tag}")),
        None => read.decoder.encode(signature),
    };

    let edit = StreamedEdit {
        range: place.bytes,
        replacement,
        source_length: read.length,
        source_digest: read.digest,
    };
    let reread = write(&operation, read.copying, read.input, &edit)?;
    Ok(StreamedSigning {
        policy,
        edit,
        references: covered.elements,
        reread,
    })
}

/// What each `Reference` of the template covers in the document that is read.
/// `None` if that is nothing.
fn parts(
    ctx: &SignContext<'_>,
    template: &XmlDocument,
    budgets: &mut SigningOperationBudgets,
) -> Result<Vec<Option<Part>>, SigningError> {
    ctx.validate_owned_document_input(template)?;
    if let Some(id) = ctx.start_node_id
        && template
            .with_view(|view| holds_id(view.document().root_element(), id, ctx.id_attributes))
    {
        return Err(unavailable_start_node(id).into());
    }
    let external = ctx.external_resource_context();
    // The chains end with the canonicalization that signing generates.
    let generated = generated_c14n_edits(
        template,
        0,
        (&ctx.policy, budgets.xpath_parse.admitted_callers()),
        external.is_configured(),
    )?
    .iter()
    .map(|edit| edit.digest_value)
    .collect::<Vec<_>>();
    let request = SigningReferenceRequest {
        target_signature: 0,
        id_attributes: ctx.id_attributes,
        external_resources: &external,
        generated: &generated,
        streamed: &[],
        speculative: false,
        provider: ctx.provider,
    };
    let inputs = collect_signing_reference_inputs(template, &ctx.policy, budgets, request)?;
    if !inputs.manifests.is_empty() {
        return Err(NotStreamable::Manifest.into());
    }
    inputs
        .signed_info
        .iter()
        .enumerate()
        .map(|(index, reference)| {
            let parsed = ParsedReference {
                index,
                uri: &reference.uri,
                transforms: &reference.transforms,
                algorithm: reference.digest_method,
            };
            let semantics = ctx.policy.transforms.same_document_id_semantics;
            Ok(Part::of(&parsed, semantics, &budgets.transforms)?)
        })
        .collect()
}

fn targets<'t>(
    ctx: &'t SignContext<'_>,
    parts: &'t [Option<Part>],
    budgets: &'t SigningOperationBudgets,
) -> Result<Vec<Target<'t, Digesting<'t>>>, SigningError> {
    parts
        .iter()
        .flatten()
        .map(|part| {
            let request = DigestRequest {
                provider: ctx.provider,
                algorithm: part.algorithm,
                retain_pre_digest: false,
                retention: RetainedCharge::Uncanonicalized,
                empty_input: ctx.policy.transforms.empty_digest_input,
            };
            // No signature is made if any Reference fails.
            part.target(request, &budgets.transforms, |_| false)
                .map_err(|error| map_reference_digest_error(error).into())
        })
        .collect()
}

/// Reads the document to its end and finds the place for the signature.
fn read<'s, 't>(
    ctx: &'t SignContext<'_>,
    operation: &Operation<'s>,
    input: StreamedInput<'s>,
    output: StreamedOutput<'s>,
    targets: &mut [Target<'t, Digesting<'t>>],
    budgets: &SigningOperationBudgets,
) -> Result<(ReadDocument<'s>, InsertionPlace), SigningError> {
    let maximum = ctx.policy.resources.max_streamed_prefix_bytes;
    let copying = match output {
        StreamedOutput::Observed(sink) => Some(Copying::observed(sink, maximum)),
        StreamedOutput::Staged(sink) => Some(Copying::staged(
            sink,
            maximum,
            ctx.policy.xml.streaming_source_replay,
        )),
        StreamedOutput::Edit => None,
    };
    let text = operation.begin(input, false)?.copied(copying);
    let mut insertion = Insertion::new(ctx.start_node_id, &ctx.policy.resources);
    let mut walk = Walk {
        reader: operation.events(text)?,
        targets,
        registrations: ctx.id_attributes,
        selected: None,
        // Those of the document are content like any other.
        refuses_manifests: false,
        xml_base: budgets.transforms.xml_base_resolution(),
        positions: Positions::new(),
        insertion: Some(&mut insertion),
    };
    walk.whole().map_err(|stop| operation.stopped(stop))?;
    let read = walk.reader.into_characters().read_whole()?;
    let place = insertion
        .found()
        .map_err(|id| unavailable_start_node(&id))?;
    if place.covered {
        return Err(signature_value_cycle().into());
    }
    Ok((read, place))
}

/// What the reading found, per `Reference` of the template.
struct Covered<'p> {
    /// Absent where the signature itself or a resource decides.
    digests: Vec<Option<StreamedDigest<'p>>>,
    elements: Vec<Option<StreamedElement>>,
}

fn digests<'p>(
    parts: &'p [Option<Part>],
    targets: Vec<Target<'_, Digesting<'_>>>,
) -> Result<Covered<'p>, SigningDigestError> {
    let mut covered = Covered {
        digests: Vec::with_capacity(parts.len()),
        elements: Vec::with_capacity(parts.len()),
    };
    let mut targets = targets.into_iter();
    for part in parts {
        let read = part
            .as_ref()
            .zip(part.as_ref().and_then(|_| targets.next()));
        let (digest, element) = match read {
            Some((part, target)) => digest(part.id.as_deref(), target)?,
            None => (None, None),
        };
        covered.digests.push(digest);
        covered.elements.push(element);
    }
    Ok(covered)
}

fn digest<'p>(
    id: Option<&'p str>,
    target: Target<'_, Digesting<'_>>,
) -> Result<(Option<StreamedDigest<'p>>, Option<StreamedElement>), SigningDigestError> {
    if let Some(id) = id {
        match target.met {
            // The signature may hold the element.
            Occurrence::None => return Ok((None, None)),
            Occurrence::One => {}
            Occurrence::Several => {
                return Err(TransformError::ElementNotFound(id.to_owned()).into());
            }
        }
    }
    let digest = target
        .passing
        .map(|passing| passing.sink.finish())
        .transpose()
        .map_err(map_reference_digest_error)?;
    Ok((digest.map(|digest| (id, digest.digest)), target.element))
}

/// The template inside the tags of the elements around its place.
fn small_document(
    operation: &Operation<'_>,
    place: &InsertionPlace,
    template: &str,
    budgets: &SigningOperationBudgets,
    ctx: &SignContext<'_>,
) -> Result<XmlDocument, SigningError> {
    let length = place.before.len() + template.len() + place.after.len();
    SmallDocument::admit_length(&ctx.policy.resources, length)?;
    let xml = [&place.before, template, &place.after].concat();
    Ok(operation.held_document(xml, &budgets.transforms)?)
}

/// The signature in the text of the small document.
fn signature_in<'d>(document: &'d str, place: &InsertionPlace) -> &'d str {
    &document[place.before.len()..document.len() - place.after.len()]
}

/// Return the serialization of the signed small document, which is a security
/// element that a streaming operation holds whole.
struct SmallDocument<'o, 's> {
    operation: &'o Operation<'s>,
    read: &'o ReadDocument<'s>,
    place: &'o InsertionPlace,
}

impl SignedOutput for SmallDocument<'_, '_> {
    type Output = String;

    fn admit_length(resources: &ResourcePolicy, length: usize) -> Result<(), PolicyViolation> {
        SerializeText::admit_length(resources, length)?;
        admit_enclosed(resources.max_streamed_element_bytes, length)
    }

    /// Decides every limit on the document that the signature goes into, and
    /// on the work left to write it: only its source and its sink can fail
    /// once the key was used.
    fn admit_text(
        &self,
        project: impl FnOnce() -> Result<String, SigningError>,
    ) -> Result<(), SigningError> {
        let Self {
            operation,
            read,
            place,
        } = self;
        let signed = project()?;
        let signature = signature_in(&signed, place);
        // An end tag that is added is no longer than the empty tag it replaces.
        operation.admit_markup(signature)?;
        let (_, units) = read.decoder.layout().expect("the document was read");
        let added = match &place.unclosed {
            Some(end_tag) => units.width(">") + units.width(signature) + units.width(end_tag),
            None => units.width(signature),
        };
        operation.admit_edited(read.length, &place.bytes, added)?;
        if read.copying.as_ref().is_some_and(Copying::rereads) {
            operation.work().admit(read.length)?;
        }
        Ok(())
    }

    fn finish(
        context: &SignContext<'_>,
        operation: &mut SigningExecution<'_>,
        mutation: OperationNodeId,
        document: &mut XmlDocument,
        replacement: &[(crate::NodeIdentity, String)],
        key_info: Option<&SplicedElement>,
    ) -> Result<String, SigningError> {
        SerializeText::finish(
            context,
            operation,
            mutation,
            document,
            replacement,
            key_info,
        )
    }
}

/// Writes the rest of the signed document. Returns whether its source was read
/// twice for that.
fn write<'s>(
    operation: &Operation<'s>,
    copying: Option<Copying<'s>>,
    input: StreamedInput<'s>,
    edit: &StreamedEdit,
) -> Result<bool, StreamingError> {
    let Some(copying) = copying else {
        return Ok(false);
    };
    let Some(sink) = copying.finish(&edit.range, &edit.replacement)? else {
        return Ok(false);
    };
    let second: DigestOutput = operation
        .reread(input, edit.source_length)?
        .copy_from(edit.range.end, sink)?;
    if *second != *edit.source_digest {
        return Err(StreamingError::SourceChanged);
    }
    Ok(true)
}

impl From<StreamingError> for SigningError {
    fn from(error: StreamingError) -> Self {
        match error {
            StreamingError::Policy(error) => error.into(),
            StreamingError::Provider(error) => SigningDigestError::from(error).into(),
            StreamingError::NotStreamable(error) => error.into(),
            StreamingError::Document(XmlDocumentError::Parse(error)) => {
                Self::XmlMutation(XmlMutationError::XmlParse(error))
            }
            StreamingError::Document(error) => error.into(),
            StreamingError::Canonicalization(error) => error.into(),
            StreamingError::Digest(error) => map_reference_digest_error(error).into(),
            StreamingError::Source(error) => Self::Source(error),
            StreamingError::Destination(error) => Self::Destination(error),
            StreamingError::SourceChanged => Self::SourceChanged,
            StreamingError::SourceReadOnce { maximum } => Self::SourceReadOnce { maximum },
            StreamingError::AnotherSignature
            | StreamingError::MissingSignature
            | StreamingError::SelectedNodeUnavailable { .. } => {
                unreachable!("signing looks for no signature in the document")
            }
        }
    }
}
