//! The reading of the document, and the `EncryptedData` written meanwhile.

use super::super::{
    BoundEncryption, EncryptedDataType, EncryptionOperationBudgets, XmlEncError,
    compile_encryption_plan,
};
use super::StreamedEncryption;
use super::sealing::Sealing;
use crate::operation::OperationExecutionContext;
use crate::policy::{PolicyViolation, resource_name};
use crate::provider::ProviderCapability;
use crate::xml::dom::Node;
use crate::xml::stream::{Characters as _, Element, Event, EventReader, Item, Units};
use crate::xmldsig::streamed::characters::StreamedText;
use crate::xmldsig::streamed::copying::Copying;
use crate::xmldsig::streamed::operation::Operation;
use crate::xmldsig::streamed::walk::{Occurrence, Stop};
use crate::xmldsig::streamed::{NotStreamable, StreamedEdit, StreamedInput, StreamedOutput};

pub(super) fn encrypt<'s>(
    bound: &'s BoundEncryption<'_>,
    input: StreamedInput<'s>,
    id: Option<&str>,
    output: StreamedOutput<'s>,
) -> Result<StreamedEncryption, XmlEncError> {
    let content = match bound.encrypted_type {
        EncryptedDataType::Element => false,
        EncryptedDataType::Content => true,
        EncryptedDataType::Other(_) => {
            return Err(XmlEncError::InvalidEncryptionConfig(
                "document encryption requires Element or Content Type".into(),
            ));
        }
    };
    let policy = bound.policy;
    bound.validate_configuration_with_policy(policy)?;
    let provider = bound.provider;
    provider.require_capability(ProviderCapability::Encrypt(bound.algorithm))?;
    if !provider.supports(ProviderCapability::IncrementalEncryption(bound.algorithm)) {
        return Err(NotStreamable::Encryption {
            provider: provider.name(),
            algorithm: bound.algorithm.uri(),
        }
        .into());
    }
    let resources = &policy.resources;
    let operation = Operation::new(provider, resources, policy.xml, bound.xml_backend)?;
    let budgets = EncryptionOperationBudgets::from_policy(policy).streaming(operation.work());
    let mut execution = OperationExecutionContext::new(policy.clone(), budgets, None);
    bound.record_configuration(&execution);
    let keys = bound.recipients.len() + usize::from(bound.direct_key.is_some());
    let plan = compile_encryption_plan(&mut execution, keys, false, None)?;

    let edit = matches!(output, StreamedOutput::Edit).then(Vec::new);
    let copying = Copying::of(
        output,
        resources.max_streamed_prefix_bytes,
        Some(policy.xml.streaming_source_replay),
    );
    let text = operation.begin(input, false)?.copied(copying);
    let mut document = Reading {
        reader: operation.events(text)?,
        operation: &operation,
        id,
        met: Occurrence::None,
        depth: 0,
        edit,
        max_edit: resources.max_streamed_prefix_bytes,
    };
    let start = document.target()?;
    let keys = bound.prepare_keys(&execution, &plan, None)?;
    let range = execution.run(plan.crypto, || {
        let nonce = bound.generated_nonce()?;
        let encrypted_type = Some(&bound.encrypted_type);
        let markup = bound.render(&keys, nonce.as_ref(), encrypted_type, b"")?;
        let maximum = resources.max_streamed_element_bytes;
        if markup.len() > maximum {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::STREAMED_ELEMENT_BYTES,
                maximum,
                actual: markup.len(),
            }
            .into());
        }
        let held = operation.held_document(markup.clone(), &execution.budgets().xml_parse)?;
        let around = document.depth - usize::from(!content);
        held.with_view(|view| {
            let depth = view
                .document()
                .descendants()
                .filter(Node::is_element)
                .map(|node| node.ancestors().filter(Node::is_element).count())
                .max()
                .unwrap_or_default();
            check_depth(around + depth, resources.max_xml_depth)
        })?;
        // The keys come first, so the last `CipherValue` is that of the data.
        let place = markup
            .rfind("</xenc:CipherValue>")
            .expect("the ciphertext is in the encrypted data");
        let parameters = bound.cipher_parameters(nonce.as_ref());
        let sealing = Sealing::begin(
            bound,
            keys.content_key.as_ref(),
            parameters,
            operation.work(),
        )?;
        document.encrypt(&start, content, markup.split_at(place), sealing)
    })?;
    execution.run(plan.evidence, || document.rest())?;

    let read = document.reader.into_characters().read_whole()?;
    let is_edit = document.edit.is_some();
    let edit = StreamedEdit {
        range,
        replacement: document.edit.unwrap_or_default(),
        source_length: read.length,
        source_digest: read.digest,
    };
    let reread = operation.write(read.copying, read.input, &edit)?;
    Ok(StreamedEncryption {
        policy: execution.audit(bound.identity),
        edit: is_edit.then_some(edit),
        reread,
    })
}

fn check_depth(actual: usize, maximum: usize) -> Result<(), XmlEncError> {
    if actual <= maximum {
        return Ok(());
    }
    Err(PolicyViolation::ResourceLimit {
        resource: resource_name::XML_DEPTH,
        maximum,
        actual,
    }
    .into())
}

struct Reading<'r, 's> {
    reader: EventReader<StreamedText<'s>>,
    operation: &'r Operation<'s>,
    /// The ID of the element to encrypt, `None` for the document element.
    id: Option<&'r str>,
    met: Occurrence,
    /// How many elements are open.
    depth: usize,
    /// What replaces the element, unless a copy takes it.
    edit: Option<Vec<u8>>,
    max_edit: usize,
}

impl Reading<'_, '_> {
    fn next(&mut self) -> Result<Option<Item>, XmlEncError> {
        let item = self
            .reader
            .next()
            .map_err(|failure| self.operation.stopped(Stop::from(failure)))?;
        match item.as_ref().map(|item| &item.event) {
            Some(Event::Start(element)) => {
                if self.is_target(element) {
                    self.met = self.met.next();
                }
                self.depth += 1;
            }
            Some(Event::End) => self.depth -= 1,
            _ => {}
        }
        Ok(item)
    }

    fn is_target(&self, element: &Element) -> bool {
        let Some(id) = self.id else {
            return self.depth == 0;
        };
        element.attributes().any(|attribute| {
            attribute.namespace.is_none()
                && ["Id", "ID", "id"].contains(&attribute.name.as_str())
                && attribute.value == id
        })
    }

    /// Reads up to the element to encrypt and returns its start tag.
    fn target(&mut self) -> Result<Item, XmlEncError> {
        while let Some(item) = self.next()? {
            if self.met == Occurrence::One {
                return Ok(item);
            }
        }
        Err(XmlEncError::EncryptionTargetNotFound)
    }

    /// Reads the element that `start` starts, or its content, and puts its
    /// ciphertext between the two parts of `markup` in its place. Returns the
    /// bytes replaced.
    fn encrypt(
        &mut self,
        start: &Item,
        content: bool,
        markup: (&str, &str),
        mut sealing: Sealing<'_>,
    ) -> Result<core::ops::Range<u64>, XmlEncError> {
        let inside = self.depth;
        let tag = self.reader.text_of(start);
        // An empty-element tag gets an end tag.
        let unclosed = (content && tag.ends_with("/>")).then(|| end_tag(start));
        if !content {
            sealing.take(tag)?;
        }
        let first = if unclosed.is_some() {
            start.bytes.end - self.units().width("/>")
        } else if content {
            start.bytes.end
        } else {
            start.bytes.start
        };
        self.reader.characters_mut().replaced_from(first)?;
        if unclosed.is_some() {
            self.replace_with(">")?;
        }
        self.replace_with(markup.0)?;
        let end = loop {
            let item = self.next()?.expect("a document ends after its elements do");
            let ended = self.depth < inside;
            if !(ended && content) {
                sealing.take(self.reader.text_of(&item))?;
            }
            if ended {
                break item;
            }
            if sealing.is_due() {
                self.replace_with(sealing.ready()?)?;
            }
        };
        self.replace_with(sealing.finish()?)?;
        self.replace_with(markup.1)?;
        if let Some(tag) = &unclosed {
            self.replace_with(tag)?;
        }
        let last = if content {
            end.bytes.start
        } else {
            end.bytes.end
        };
        self.reader.characters_mut().replaced_to(last)?;
        Ok(first..last)
    }

    /// Reads to the end of the document.
    fn rest(&mut self) -> Result<(), XmlEncError> {
        while self.next()?.is_some() {}
        if self.met == Occurrence::Several {
            return Err(XmlEncError::AmbiguousEncryptionTarget);
        }
        Ok(())
    }

    fn units(&mut self) -> Units {
        let (_, units) = self
            .reader
            .characters_mut()
            .layout()
            .expect("the encoding is known once an element was read");
        units
    }

    fn replace_with(&mut self, text: &str) -> Result<(), XmlEncError> {
        let characters = self.reader.characters_mut();
        let bytes = characters.encoded(text);
        let Some(edit) = &mut self.edit else {
            return Ok(characters.replace_with(&bytes)?);
        };
        if bytes.len() > self.max_edit - edit.len() {
            return Err(PolicyViolation::ResourceLimitExceeded {
                resource: resource_name::STREAMED_PREFIX_BYTES,
                maximum: self.max_edit,
            }
            .into());
        }
        edit.extend_from_slice(&bytes);
        Ok(())
    }
}

/// The end tag of the element that `start` starts.
fn end_tag(start: &Item) -> String {
    let Event::Start(element) = &start.event else {
        unreachable!("the item is a start tag");
    };
    match &element.prefix {
        Some(prefix) => format!("</{prefix}:{}>", element.name),
        None => format!("</{}>", element.name),
    }
}
