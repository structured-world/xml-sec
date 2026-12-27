//! The characters of a document as its bytes arrive, digested on the way and
//! held from the start for as long as a signature may still need them.

#[cfg(feature = "xmlenc")]
use alloc::borrow::Cow;
use alloc::{string::String, vec, vec::Vec};

#[cfg(feature = "xmldsig-sign")]
use super::DocumentSink;
#[cfg(feature = "xmldsig-sign")]
use super::copying::{Copying, write};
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
    /// How many bytes the document had when it was read before.
    known_length: Option<u64>,
    read: usize,
    buffer: Vec<u8>,
    /// The source has no more bytes.
    ended: bool,
    /// Every character handed out so far, until it is dropped.
    held: Option<String>,
    /// The most bytes of text that a signature may need held.
    max_held: usize,
    /// How much of the held text was handed out again, while it is.
    again: Option<usize>,
    #[cfg(feature = "xmldsig-sign")]
    copying: Option<Copying<'s>>,
}

/// A document that was read whole, for a part of it to be replaced.
#[cfg(feature = "xmldsig-sign")]
pub(crate) struct ReadDocument<'s> {
    pub(crate) digest: DigestOutput,
    pub(crate) length: u64,
    pub(crate) input: StreamedInput<'s>,
    pub(crate) copying: Option<Copying<'s>>,
    pub(crate) decoder: Decoder,
}

#[cfg(feature = "xmldsig-sign")]
impl<'s> StreamedText<'s> {
    /// Copies the bytes of the document as they are read.
    pub(crate) fn copied(mut self, copying: Option<Copying<'s>>) -> Self {
        self.copying = copying;
        self
    }

    /// Puts `bytes` next in the place of the replaced range of the copy.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn replace_with(&mut self, bytes: &[u8]) -> Result<(), StreamingError> {
        self.copying
            .as_mut()
            .map_or(Ok(()), |copying| copying.replace_with(bytes))
    }

    /// `text` in the encoding of the document, of which text was read.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn encoded<'t>(&self, text: &'t str) -> Cow<'t, [u8]> {
        self.decoder.encode(text)
    }

    pub(crate) fn read_whole(self) -> Result<ReadDocument<'s>, StreamingError> {
        debug_assert!(self.ended, "the document was read to its end");
        Ok(ReadDocument {
            digest: self.digest.finish()?,
            length: self.read as u64,
            input: self.input,
            copying: self.copying,
            decoder: self.decoder,
        })
    }

    /// Reads the document to write its bytes from `from` on to `sink`, and
    /// returns the digest of all of them.
    pub(crate) fn copy_from(
        mut self,
        from: u64,
        sink: &mut dyn DocumentSink,
    ) -> Result<DigestOutput, StreamingError> {
        while !self.ended {
            let start = self.read as u64;
            let filled = self.take()?;
            let skipped = usize::try_from(from.max(start) - start)
                .map_or(filled, |skipped| skipped.min(filled));
            write(sink, &self.buffer[skipped..filled])?;
        }
        Ok(self.digest.finish()?)
    }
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
            known_length: None,
            read: 0,
            buffer: vec![0; WINDOW],
            ended: false,
            held: hold.then(String::new),
            max_held: resources.max_streamed_prefix_bytes,
            again: None,
            #[cfg(feature = "xmldsig-sign")]
            copying: None,
        })
    }

    /// Expects the `length` bytes that the document had when it was read
    /// before.
    pub(crate) fn known(mut self, length: u64) -> Self {
        self.known_length = Some(length);
        self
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

    /// The digest of the document, its length and its source. Bytes not read
    /// yet are read for the digest only.
    pub(crate) fn finish(
        mut self,
    ) -> Result<(DigestOutput, u64, StreamedInput<'s>), StreamingError> {
        while !self.ended {
            self.take()?;
        }
        Ok((self.digest.finish()?, self.read as u64, self.input))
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
            // Before more is asked for: the source may fail then, or never
            // answer, though these bytes already decide.
            self.admit(count)?;
            filled += count;
        }
        self.digest.update(&self.buffer[..filled])?;
        #[cfg(feature = "xmldsig-sign")]
        if let Some(copying) = &mut self.copying {
            let rereadable = matches!(self.input, StreamedInput::Rereadable(_));
            copying.take(&self.buffer[..filled], rereadable)?;
        }
        Ok(filled)
    }

    /// Counts the next `count` bytes of the document, if it may have them.
    fn admit(&mut self, count: usize) -> Result<(), StreamingError> {
        // Asked before the limits, which the document kept when it was read
        // before: one that reaches them now is another one.
        if self
            .known_length
            .is_some_and(|length| (self.read + count) as u64 > length)
        {
            return Err(StreamingError::SourceChanged);
        }
        if count > self.maximum - self.read {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::STREAMED_DOCUMENT_BYTES,
                maximum: self.maximum,
                // Clamped for the diagnostic only.
                actual: self.read.saturating_add(count),
            }
            .into());
        }
        self.read += count;
        self.work.charge(count)?;
        Ok(())
    }

    fn read_on(&mut self, text: &mut String) -> Result<bool, StreamingError> {
        // More is asked for only when the characters at hand end no further
        // construct, so a signature that is still open ends after them. Past
        // the limit it cannot use them, however long the construct becomes.
        // Text that passes the limit only now is kept for this one read: the
        // signature may end in it within the limit.
        self.held.take_if(|held| held.len() > self.max_held);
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

    #[cfg(feature = "xmldsig-sign")]
    fn passed(&mut self, end: u64) -> Result<(), StreamingError> {
        self.copying
            .as_mut()
            .map_or(Ok(()), |copying| copying.passed(end))
    }

    #[cfg(feature = "xmldsig-sign")]
    fn replaced_from(&mut self, place: u64) -> Result<(), StreamingError> {
        self.copying
            .as_mut()
            .map_or(Ok(()), |copying| copying.replaced_from(place))
    }

    #[cfg(feature = "xmlenc")]
    fn holds_replaced(&mut self, bytes: usize) -> Result<(), StreamingError> {
        self.copying
            .as_mut()
            .map_or(Ok(()), |copying| copying.holds_replaced(bytes))
    }

    #[cfg(feature = "xmldsig-sign")]
    fn replaced_to(&mut self, end: u64) -> Result<(), StreamingError> {
        let rereadable = self.is_rereadable();
        self.copying
            .as_mut()
            .map_or(Ok(()), |copying| copying.replaced_to(end, rereadable))
    }
}
