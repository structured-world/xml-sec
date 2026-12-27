//! The reading of the document, and the plaintext that comes of it.

use super::super::{
    DecryptContext, DecryptedContent, DecryptionInput, DecryptionOperationBudgets, HeldDocument,
    XmlEncError, prepare_document_replacement, replacement_type,
};
use super::scan::Scan;
use super::{EncryptedDataSelection, StreamedDecryption};
use crate::document::XmlDocumentError;
use crate::xmldsig::streamed::copying::Copying;
use crate::xmldsig::streamed::error::StreamingError;
use crate::xmldsig::streamed::operation::Operation;
use crate::xmldsig::streamed::{StreamedEdit, StreamedInput, StreamedOutput};
use crate::xmldsig::transforms::ReferenceDigestError;

pub(super) fn decrypt<'s>(
    ctx: &'s DecryptContext<'_>,
    input: StreamedInput<'s>,
    selection: EncryptedDataSelection<'_>,
    output: StreamedOutput<'s>,
) -> Result<StreamedDecryption, XmlEncError> {
    let resources = &ctx.policy.resources;
    let operation = Operation::new(ctx.provider, resources, ctx.policy.xml, ctx.xml_backend)?;
    // The plaintext may not be written before the whole document was accepted.
    let copying = Copying::of(output, resources.max_streamed_prefix_bytes, None);
    let text = operation.begin(input, false)?.copied(copying);
    let scanned = Scan::new(selection, ctx.id_attributes, resources).read(&operation, text)?;

    let budgets = DecryptionOperationBudgets::from_policy(&ctx.policy).streaming(operation.work());
    let document = operation.held_document(scanned.document, &budgets.xml_parse)?;
    let mut accepted = document.with_view(|view| {
        let node = view
            .document()
            .descendants()
            .find(|node| node.is_element() && node.range().start == scanned.offset)
            .expect("the small document holds the selected element");
        let target = view.node_identity(node);
        let length = view.markup(node).len();
        let wanted = replacement_type(node.attribute("Type"));
        let held = HeldDocument::new(view.document(), node.id(), scanned.ciphertext);
        ctx.process_decryption_input(
            DecryptionInput::Held(&held),
            Some((document.identity(), document.generation())),
            false,
            budgets,
            |content, parse_work| {
                let DecryptedContent::Xml(plaintext) = content else {
                    return Err(XmlEncError::ReplacementRequiresXml);
                };
                // It has to fit where the encrypted data stood.
                prepare_document_replacement(
                    ctx,
                    &document,
                    (target, length),
                    wanted.as_ref(),
                    &plaintext,
                    parse_work,
                )?;
                Ok(plaintext)
            },
        )
    })?;
    let plaintext = core::mem::take(&mut accepted.output);

    operation.work().charge(plaintext.len())?;
    let read = scanned.read;
    let replacement = read.decoder.encode(&plaintext);
    let edit = if let Some(copying) = read.copying {
        let unwritten = copying.finish(&replacement)?;
        debug_assert!(unwritten.is_none(), "the rest of the document was held");
        None
    } else {
        Some(StreamedEdit {
            range: scanned.element.bytes.clone(),
            replacement: replacement.into_owned(),
            source_length: read.length,
            source_digest: read.digest,
        })
    };
    Ok(StreamedDecryption {
        policy: accepted.operation.audit(ctx.identity.as_ref()),
        element: scanned.element,
        edit,
    })
}

impl From<StreamingError> for XmlEncError {
    fn from(error: StreamingError) -> Self {
        match error {
            StreamingError::Policy(error) => error.into(),
            StreamingError::Provider(error)
            | StreamingError::Digest(ReferenceDigestError::Provider(error)) => error.into(),
            StreamingError::NotStreamable(error) => error.into(),
            StreamingError::Document(XmlDocumentError::Parse(error)) => error.into(),
            StreamingError::Document(error) => error.into(),
            StreamingError::Source(error) => Self::Source(error),
            StreamingError::Destination(error) => Self::Destination(error),
            StreamingError::SourceChanged => Self::SourceChanged,
            StreamingError::SourceReadOnce { maximum } => Self::SourceReadOnce { maximum },
            StreamingError::Canonicalization(_)
            | StreamingError::Digest(_)
            | StreamingError::AnotherSignature
            | StreamingError::MissingSignature
            | StreamingError::SelectedNodeUnavailable { .. } => {
                unreachable!("decryption looks for no signature in the document")
            }
        }
    }
}
