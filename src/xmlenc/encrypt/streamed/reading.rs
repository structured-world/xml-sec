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
use crate::xml::stream::{Characters, Element, Event, EventReader, Item, Units};
use crate::xmldsig::streamed::characters::StreamedText;
use crate::xmldsig::streamed::copying::Copying;
use crate::xmldsig::streamed::enclosed::end_tags;
use crate::xmldsig::streamed::error::StreamingError;
use crate::xmldsig::streamed::operation::Operation;
use crate::xmldsig::streamed::walk::{Occurrence, Stop};
use crate::xmldsig::streamed::{NotStreamable, StreamedEdit, StreamedInput, StreamedOutput};
use crate::xmlenc::small_document::SmallDocument;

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
        // Which other attributes are IDs is known to the application that
        // decrypts.
        encrypted: SmallDocument::new(&[], resources),
        edit,
        written: 0,
    };
    let target = document.target()?;
    let keys = bound.prepare_keys(&execution, &plan, None)?;
    let range = execution.run(plan.crypto, || {
        let nonce = bound.generated_nonce()?;
        let encrypted_type = Some(&bound.encrypted_type);
        let markup = bound.render(&keys, nonce.as_ref(), encrypted_type, b"")?;
        document.pass_data(&markup)?;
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
        document.encrypt(&target, markup.split_at(place), sealing)
    })?;
    execution.run(plan.evidence, || document.rest())?;
    // Decryption with these limits has to be able to parse it as well.
    let encrypted = document.encrypted.into_text();
    operation.held_document(encrypted, &execution.budgets().xml_parse)?;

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

/// The element to encrypt, of which the start tag was read.
struct Target {
    /// Where the bytes that are replaced start.
    first: u64,
    /// The start tag, if it is encrypted as well.
    tag: Option<String>,
    /// The end tag that an empty-element tag needs around encrypted content.
    end_tag: Option<String>,
}

/// The characters of an `EncryptedData`.
struct Markup<'m>(&'m str);

impl Characters for Markup<'_> {
    type Error = StreamingError;

    fn more(&mut self, text: &mut String) -> Result<bool, StreamingError> {
        text.push_str(self.0);
        Ok(true)
    }

    fn layout(&self) -> Option<(usize, Units)> {
        Some((0, Units::Utf8))
    }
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
    /// What decryption will hold of the encrypted document.
    encrypted: SmallDocument<'r>,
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

    /// Reads up to the start tag of the element to encrypt, that included.
    fn target(&mut self) -> Result<Target, XmlEncError> {
        while let Some(item) = self.next()? {
            let written = self.reader.text_of(&item);
            if self.met == Occurrence::None {
                self.encrypted.pass(item.event, written)?;
                continue;
            }
            let Event::Start(element) = item.event else {
                unreachable!("an element is met where it starts");
            };
            if !self.content {
                return Ok(Target {
                    first: item.bytes.start,
                    tag: Some(written.into()),
                    end_tag: None,
                });
            }
            let Some(unclosed) = written.strip_suffix("/>") else {
                self.encrypted.enter(element, written, false)?;
                return Ok(Target {
                    first: item.bytes.end,
                    tag: None,
                    end_tag: None,
                });
            };
            let end_tag = end_tags([&element]);
            self.encrypted
                .enter(element, &format!("{unclosed}>"), false)?;
            return Ok(Target {
                first: item.bytes.end - self.units().width("/>"),
                tag: None,
                end_tag: Some(end_tag),
            });
        }
        Err(XmlEncError::EncryptionTargetNotFound)
    }

    /// Passes `markup`, the `EncryptedData` without its ciphertext, on to the
    /// encrypted document. Its tags are limited like those that are read.
    fn pass_data(&mut self, markup: &str) -> Result<(), XmlEncError> {
        let mut reader = self.operation.events(Markup(markup))?;
        let mut begun = false;
        while let Some(item) = reader
            .next()
            .map_err(|failure| self.operation.stopped(Stop::from(failure)))?
        {
            let written = reader.text_of(&item);
            match item.event {
                Event::Start(element) => {
                    self.encrypted.enter(element, written, !begun)?;
                    begun = true;
                }
                event => self.encrypted.pass(event, written)?,
            }
        }
        Ok(())
    }

    /// Reads the element, or its content, and puts its ciphertext between the
    /// two parts of `markup` in its place. Returns the bytes replaced.
    fn encrypt(
        &mut self,
        target: &Target,
        markup: (&str, &str),
        mut sealing: Sealing<'_>,
    ) -> Result<core::ops::Range<u64>, XmlEncError> {
        let content = self.content;
        let inside = self.depth;
        let first = target.first;
        if let Some(tag) = &target.tag {
            sealing.take(tag)?;
        }
        self.reader.characters_mut().replaced_from(first)?;
        if target.end_tag.is_some() {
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
        if let Some(tag) = &target.end_tag {
            self.replace_with(tag)?;
        }
        if content {
            let written = self.reader.text_of(&end);
            self.encrypted
                .leave(target.end_tag.as_deref().unwrap_or(written))?;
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
        while let Some(item) = self.next()? {
            let written = self.reader.text_of(&item);
            self.encrypted.pass(item.event, written)?;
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
