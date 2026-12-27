//! The reading of the document, and the `EncryptedData` written meanwhile.

use super::super::{
    BoundEncryption, EncryptedDataType, EncryptionOperationBudgets, XmlEncError,
    compile_encryption_plan,
};
use super::StreamedEncryption;
use super::sealing::Sealing;
use crate::operation::OperationExecutionContext;
use crate::policy::{PolicyViolation, ResourcePolicy, resource_name};
use crate::provider::ProviderCapability;
use crate::xml::stream::{Characters as _, Element, Event, EventReader, Item, Units};
use crate::xmldsig::streamed::characters::StreamedText;
use crate::xmldsig::streamed::copying::Copying;
use crate::xmldsig::streamed::enclosed::{Enclosed, admit_enclosed, end_tags};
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
        resources,
        id,
        content,
        met: Occurrence::None,
        depth: 0,
        around: Enclosed::new(resources),
        open: Vec::new(),
        beside: 0,
        edit,
        written: 0,
    };
    let start = document.target()?;
    let keys = bound.prepare_keys(&execution, &plan, None)?;
    let range = execution.run(plan.crypto, || {
        let nonce = bound.generated_nonce()?;
        let encrypted_type = Some(&bound.encrypted_type);
        let markup = bound.render(&keys, nonce.as_ref(), encrypted_type, b"")?;
        let held = document.enclosed(&start, &markup)?;
        operation.held_document(held, &execution.budgets().xml_parse)?;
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
        document.encrypt(&start, markup.split_at(place), sealing)
    })?;
    execution.run(plan.evidence, || document.rest())?;

    let read = document.reader.into_characters().read_whole()?;
    operation.admit_edited(read.length, &range, document.written)?;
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

struct Reading<'r, 's> {
    reader: EventReader<StreamedText<'s>>,
    operation: &'r Operation<'s>,
    resources: &'r ResourcePolicy,
    /// The ID of the element to encrypt, `None` for the document element.
    id: Option<&'r str>,
    /// Its content is encrypted, not the element itself.
    content: bool,
    met: Occurrence,
    /// How many elements are open.
    depth: usize,
    /// The start tags that are open before the element to encrypt, and their
    /// elements from the outside in.
    around: Enclosed,
    open: Vec<Element>,
    /// How many bytes decryption will hold at the place reached after the
    /// encrypted data.
    beside: usize,
    /// What replaces the element, unless a copy takes it.
    edit: Option<Vec<u8>>,
    /// How many bytes replace it so far.
    written: u64,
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
            match item.event {
                Event::Start(_) => self.around.enter(self.reader.text_of(&item))?,
                Event::End => {
                    self.around.leave();
                    self.open.pop();
                }
                _ => {}
            }
            if let Event::Start(element) = item.event {
                self.open.push(element);
            }
        }
        Err(XmlEncError::EncryptionTargetNotFound)
    }

    /// The small document that decryption will hold and parse: `markup`, an
    /// `EncryptedData` without its ciphertext, in the place of the element
    /// that `start` starts or of its content, inside the tags of the elements
    /// around it. Its tags were not read, so they are admitted here.
    fn enclosed(&mut self, start: &Item, markup: &str) -> Result<String, XmlEncError> {
        self.operation.admit_markup(markup)?;
        if self.content {
            let tag = self.reader.text_of(start);
            match tag.strip_suffix("/>") {
                Some(unclosed) => {
                    self.around.enter(unclosed)?;
                    self.around.hold(">")?;
                }
                None => self.around.enter(tag)?,
            }
        }
        self.around.hold(markup)?;
        if self.content {
            self.around.hold(&end_tag(start))?;
        }
        self.beside = self.around.len();
        self.around.hold(&end_tags(self.open.iter().rev()))?;
        Ok(self.around.take_text())
    }

    /// Reads the element that `start` starts, or its content, and puts its
    /// ciphertext between the two parts of `markup` in its place. Returns the
    /// bytes replaced.
    fn encrypt(
        &mut self,
        start: &Item,
        markup: (&str, &str),
        mut sealing: Sealing<'_>,
    ) -> Result<core::ops::Range<u64>, XmlEncError> {
        let content = self.content;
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
        // Decryption holds the start tags that are open at each place beside
        // the encrypted data, and the end tags of the elements around that.
        let mut open = Vec::new();
        let maximum = self.resources.max_streamed_element_bytes;
        while let Some(item) = self.next()? {
            if matches!(item.event, Event::End)
                && let Some(tag) = open.pop()
            {
                self.beside -= tag;
            } else if matches!(item.event, Event::Start(_) | Event::End) {
                let tag = self.reader.text_of(&item).len();
                if matches!(item.event, Event::Start(_)) {
                    open.push(tag);
                }
                self.beside += tag;
                admit_enclosed(maximum, self.beside)?;
            }
        }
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
        self.written += bytes.len() as u64;
        let Some(edit) = &mut self.edit else {
            return Ok(characters.replace_with(&bytes)?);
        };
        let maximum = self.resources.max_streamed_prefix_bytes;
        if bytes.len() > maximum - edit.len() {
            return Err(PolicyViolation::ResourceLimitExceeded {
                resource: resource_name::STREAMED_PREFIX_BYTES,
                maximum,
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
    end_tags([element])
}
