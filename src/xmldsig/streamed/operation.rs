//! What stays the same for all readings of one operation.

use alloc::string::String;
#[cfg(feature = "xmldsig-sign")]
use core::ops::Range;

#[cfg(feature = "xmldsig-sign")]
use super::StreamedEdit;
use super::characters::{StreamedText, too_long_markup};
#[cfg(feature = "xmldsig-sign")]
use super::copying::Copying;
use super::error::StreamingError;
use super::walk::Stop;
use super::{NotStreamable, StreamedInput};
use crate::XmlBackend;
use crate::document::{
    DocumentParseSettings, StreamingWork, XmlDocument, XmlDocumentError, XmlParseWorkBudget,
};
#[cfg(feature = "xmldsig-sign")]
use crate::policy::resource_name;
use crate::policy::{PolicyViolation, ResourcePolicy, StreamingSourceReplay, XmlInputPolicy};
use crate::provider::{CryptoProvider, ProviderCapability};
use crate::xml::dom::{Node, ParseError, ParseLimits};
#[cfg(feature = "xmldsig-sign")]
use crate::xml::stream::holds_markup;
use crate::xml::stream::{EventReader, Failure};
use crate::xmldsig::DigestOutput;

/// One operation on a document that is read without its tree.
pub(crate) struct Operation<'s> {
    provider: &'s dyn CryptoProvider,
    resources: &'s ResourcePolicy,
    replay: StreamingSourceReplay,
    settings: DocumentParseSettings,
    work: StreamingWork,
}

impl<'s> Operation<'s> {
    pub(crate) fn new(
        provider: &'s dyn CryptoProvider,
        resources: &'s ResourcePolicy,
        xml: XmlInputPolicy,
        backend: XmlBackend,
    ) -> Result<Self, NotStreamable> {
        if !provider.supports(ProviderCapability::ConcurrentDigests) {
            return Err(NotStreamable::Provider(provider.name()));
        }
        Ok(Self {
            provider,
            resources,
            replay: xml.streaming_source_replay,
            settings: DocumentParseSettings::from_policy(xml, resources).with_backend(backend),
            work: StreamingWork::new(resources.max_streaming_work_bytes),
        })
    }

    pub(crate) fn work(&self) -> &StreamingWork {
        &self.work
    }

    /// Starts to read `input`, held from its start if `hold`.
    pub(crate) fn begin(
        &self,
        input: StreamedInput<'s>,
        hold: bool,
    ) -> Result<StreamedText<'s>, StreamingError> {
        StreamedText::begin(
            input,
            self.provider,
            self.resources,
            self.work.clone(),
            hold,
        )
    }

    pub(crate) fn events(
        &self,
        text: StreamedText<'s>,
    ) -> Result<EventReader<StreamedText<'s>>, StreamingError> {
        let limits = ParseLimits {
            // No nodes are made of what is read.
            nodes: None,
            depth: self.resources.max_xml_depth,
            namespace_bindings: self.resources.max_xml_namespace_bindings,
        };
        EventReader::new(text, limits, self.resources.max_streamed_markup_bytes)
            .map_err(|error| self.refused(error))
    }

    /// Parses the small document that stands for the one that is read.
    pub(crate) fn held_document(
        &self,
        xml: String,
        parse_work: &XmlParseWorkBudget,
    ) -> Result<XmlDocument, StreamingError> {
        self.resources.validate_xml_document_len(xml.len())?;
        XmlDocument::parse_with_settings_and_budget(xml, self.settings, parse_work)
            .map_err(|error| self.document_error(error))
    }

    /// Writes the rest of the document with its edit. Returns whether the
    /// source was read twice for that.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn write(
        &self,
        copying: Option<Copying<'s>>,
        input: StreamedInput<'s>,
        edit: &StreamedEdit,
    ) -> Result<bool, StreamingError> {
        let Some(copying) = copying else {
            return Ok(false);
        };
        let Some(sink) = copying.finish(&edit.replacement)? else {
            return Ok(false);
        };
        let second = self
            .reread(input, edit.source_length)?
            .copy_from(edit.range.end, sink)?;
        if *second != *edit.source_digest {
            return Err(StreamingError::SourceChanged);
        }
        Ok(true)
    }

    pub(crate) fn stopped(&self, stop: Stop<StreamingError>) -> StreamingError {
        match stop {
            Stop::Reading(Failure::Characters(error)) => error,
            Stop::Reading(Failure::Markup) => {
                too_long_markup(self.resources.max_streamed_markup_bytes)
            }
            Stop::Reading(Failure::Document(error)) => self.refused(error),
            Stop::Namespace(error) => StreamingError::Canonicalization(error),
            Stop::AnotherSignature => StreamingError::AnotherSignature,
            Stop::Manifest => NotStreamable::Manifest.into(),
            Stop::Limit(error) => (*error).into(),
        }
    }

    /// Whether what is put into the document may be streamed with it: its tags
    /// were not read, and may be longer than those that were.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn admit_markup(&self, markup: &str) -> Result<(), StreamingError> {
        let maximum = self.resources.max_streamed_markup_bytes;
        if holds_markup(markup, maximum) {
            Ok(())
        } else {
            Err(too_long_markup(maximum))
        }
    }

    /// Whether a document of `source_length` bytes may be streamed once
    /// `replacement` bytes in its encoding are in the place of `replaced`.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn admit_edited(
        &self,
        source_length: u64,
        replaced: &Range<u64>,
        replacement: u64,
    ) -> Result<(), PolicyViolation> {
        let length = source_length - (replaced.end - replaced.start) + replacement;
        let maximum = self.resources.max_streamed_document_bytes;
        if length > maximum as u64 {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::STREAMED_DOCUMENT_BYTES,
                maximum,
                // Clamped for the diagnostic only.
                actual: usize::try_from(length).unwrap_or(usize::MAX),
            });
        }
        Ok(())
    }

    fn refused(&self, error: ParseError) -> StreamingError {
        if error == ParseError::DtdDetected && self.settings.allow_dtd {
            return NotStreamable::DocumentType.into();
        }
        self.document_error(XmlDocumentError::Parse(error))
    }

    fn document_error(&self, error: XmlDocumentError) -> StreamingError {
        match error.into_policy_violation(self.settings) {
            Ok(error) => error.into(),
            Err(error) => StreamingError::Document(error),
        }
    }

    /// Whether the source of `text` may be read from its start a second time,
    /// now that more than `maximum` bytes would have to be held instead.
    pub(crate) fn permits_rereading(&self, text: &StreamedText<'_>) -> Result<(), StreamingError> {
        permit_rereading(
            self.replay,
            self.resources.max_streamed_prefix_bytes,
            text.is_rereadable(),
        )
    }

    /// Reads the document again from its start: the text held, or the source
    /// if the policy permits that. Returns the digest it has to match then.
    pub(crate) fn again(
        &self,
        text: StreamedText<'s>,
    ) -> Result<(StreamedText<'s>, Option<DigestOutput>), StreamingError> {
        if text.is_held() {
            return Ok((text.start_over(), None));
        }
        self.permits_rereading(&text)?;
        let (first, length, input) = text.finish()?;
        Ok((self.reread(input, length)?, Some(first)))
    }

    /// Reads a source that permits it from its start, where `length` bytes
    /// were read before.
    pub(crate) fn reread(
        &self,
        input: StreamedInput<'s>,
        length: u64,
    ) -> Result<StreamedText<'s>, StreamingError> {
        let StreamedInput::Rereadable(source) = input else {
            unreachable!("the source can be read again");
        };
        source.restart().map_err(StreamingError::Source)?;
        let text = self.begin(StreamedInput::Rereadable(source), false)?;
        Ok(text.known(length))
    }
}

/// Whether a source may be read a second time, now that more than `maximum`
/// bytes of it would have to be held instead.
pub(super) fn permit_rereading(
    replay: StreamingSourceReplay,
    maximum: usize,
    rereadable: bool,
) -> Result<(), StreamingError> {
    match replay {
        StreamingSourceReplay::Forbid => {
            Err(PolicyViolation::SourceReplayForbidden { maximum }.into())
        }
        StreamingSourceReplay::AllowOnce if rereadable => Ok(()),
        StreamingSourceReplay::AllowOnce => Err(StreamingError::SourceReadOnce { maximum }),
    }
}

/// The signature inside the `around` elements of the small document.
pub(crate) fn held_signature<'v>(root: Node<'v, 'v>, around: usize) -> Node<'v, 'v> {
    (0..around).fold(root, |element, _| {
        element
            .first_element_child()
            .expect("the signature is the only content of the elements around it")
    })
}
