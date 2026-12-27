//! The characters of a document as its bytes arrive, digested on the way and
//! held from the start for as long as a signature may still need them.

use alloc::{string::String, vec, vec::Vec};

use super::error::StreamingError;
use super::{NotStreamable, StreamedInput};
use crate::document::{StreamingWork, XmlDocumentError};
use crate::policy::{PolicyViolation, ResourcePolicy, resource_name};
use crate::provider::CryptoProvider;
use crate::xml::stream::{Characters, Decoder, Refusal, Units};
use crate::xmldsig::{DigestAlgorithm, DigestOutput, IncrementalDigest};

/// How many bytes of the document are taken at once.
const WINDOW: usize = 32 * 1024;

/// One reading of a document.
pub(crate) struct StreamedText<'s> {
    input: StreamedInput<'s>,
    decoder: Decoder,
    digest: IncrementalDigest<'s>,
    work: StreamingWork,
    /// The most bytes the document may have.
    maximum: usize,
    max_markup: usize,
    read: usize,
    buffer: Vec<u8>,
    /// The source has no more bytes.
    ended: bool,
    /// Every character handed out so far, until it is dropped.
    held: Option<String>,
    /// How much of the held text was handed out again, while it is.
    again: Option<usize>,
}

impl<'s> StreamedText<'s> {
    /// Starts to read `input`. The text is held from its start if `hold`.
    pub(crate) fn begin(
        input: StreamedInput<'s>,
        provider: &'s dyn CryptoProvider,
        resources: &ResourcePolicy,
        work: StreamingWork,
        hold: bool,
    ) -> Result<Self, StreamingError> {
        Ok(Self {
            input,
            decoder: Decoder::new(resources.max_streamed_markup_bytes),
            digest: IncrementalDigest::begin(provider, DigestAlgorithm::Sha256)?,
            work,
            maximum: resources.max_streamed_document_bytes,
            max_markup: resources.max_streamed_markup_bytes,
            read: 0,
            buffer: vec![0; WINDOW],
            ended: false,
            held: hold.then(String::new),
            again: None,
        })
    }

    /// Drops the text held, which grew longer than allowed.
    pub(crate) fn drop_held(&mut self) {
        self.held = None;
    }

    pub(crate) fn is_held(&self) -> bool {
        self.held.is_some()
    }

    pub(crate) fn is_rereadable(&self) -> bool {
        matches!(self.input, StreamedInput::Rereadable(_))
    }

    /// Hands the characters out from the start of the document again: those
    /// held, then those not read yet, of which none are held.
    pub(crate) fn start_over(mut self) -> Self {
        debug_assert!(self.is_held(), "the text was dropped");
        self.again = Some(0);
        self
    }

    /// The digest of the document and its source. Bytes not read yet are read
    /// for the digest only.
    pub(crate) fn finish(mut self) -> Result<(DigestOutput, StreamedInput<'s>), StreamingError> {
        while !self.ended {
            self.take()?;
        }
        Ok((self.digest.finish()?, self.input))
    }

    /// Takes the next bytes of the source into the digest and returns how
    /// many of the buffer they are.
    fn take(&mut self) -> Result<usize, StreamingError> {
        let mut filled = 0;
        while filled < self.buffer.len() {
            let rest = &mut self.buffer[filled..];
            let count = self.input.read(rest).map_err(StreamingError::Source)?;
            if count == 0 {
                self.ended = true;
                break;
            }
            if count > rest.len() {
                return Err(StreamingError::Source(
                    "the source reported more bytes than it was asked for".into(),
                ));
            }
            filled += count;
        }
        if filled > self.maximum - self.read {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::STREAMED_DOCUMENT_BYTES,
                maximum: self.maximum,
                // Clamped for the diagnostic only.
                actual: self.read.saturating_add(filled),
            }
            .into());
        }
        self.read += filled;
        self.work.charge(filled)?;
        self.digest.update(&self.buffer[..filled])?;
        Ok(filled)
    }

    fn read_on(&mut self, text: &mut String) -> Result<bool, StreamingError> {
        let filled = self.take()?;
        self.work.charge(filled)?;
        let start = text.len();
        self.decoder
            .decode(&self.buffer[..filled], self.ended, text)
            .map_err(|refusal| self.refused(refusal))?;
        let decoded = &text[start..];
        self.work.charge(decoded.len())?;
        if let Some(held) = &mut self.held {
            held.push_str(decoded);
        }
        Ok(self.ended)
    }

    fn refused(&self, refusal: Refusal) -> StreamingError {
        match refusal {
            Refusal::Input(error) => StreamingError::Document(XmlDocumentError::Encoding(error)),
            Refusal::Encoding(name) => NotStreamable::Encoding(name).into(),
            Refusal::Declaration => too_long_markup(self.max_markup),
        }
    }
}

/// A construct longer than the policy lets a streaming operation hold.
pub(crate) fn too_long_markup(maximum: usize) -> StreamingError {
    PolicyViolation::ResourceLimitExceeded {
        resource: resource_name::STREAMED_MARKUP_BYTES,
        maximum,
    }
    .into()
}

impl Characters for StreamedText<'_> {
    type Error = StreamingError;

    fn more(&mut self, text: &mut String) -> Result<bool, StreamingError> {
        let (Some(passed), Some(held)) = (self.again, &self.held) else {
            return self.read_on(text);
        };
        let rest = &held[passed..];
        let piece = &rest[..rest.floor_char_boundary(WINDOW)];
        self.work.charge(piece.len())?;
        text.push_str(piece);
        if piece.len() < rest.len() {
            self.again = Some(passed + piece.len());
            return Ok(false);
        }
        self.again = None;
        self.held = None;
        Ok(self.ended)
    }

    fn layout(&self) -> Option<(usize, Units)> {
        self.decoder.layout()
    }
}
