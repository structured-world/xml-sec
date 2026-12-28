//! Copies the bytes of a document while it is read, for an output in which
//! one range of them is replaced.

use alloc::vec::Vec;
use core::mem;

use super::error::StreamingError;
use super::operation::permit_rereading;
#[cfg(feature = "xmlenc")]
use super::record::{RecordWriter, StoredPart};
use super::{DocumentSink, StreamedOutput};
use crate::policy::{PolicyViolation, StreamingSourceReplay, resource_name};

/// What is copied of one reading, and where it goes.
pub(crate) struct Copying<'s> {
    sink: &'s mut dyn DocumentSink,
    /// Nothing may be written before the whole output is known.
    observed: bool,
    /// The bytes before the replaced range, if they are not written yet.
    before: Vec<u8>,
    /// What replaces the range, as far as it is known and not written yet.
    #[cfg(feature = "xmlenc")]
    replacement: Vec<u8>,
    /// Takes what follows the range, which `held` does otherwise.
    #[cfg(feature = "xmlenc")]
    rest: Option<RecordWriter<'s>>,
    /// The bytes read and neither written nor replaced.
    held: Vec<u8>,
    /// Where `held` starts in the document.
    start: u64,
    replaced: Replaced,
    /// How many bytes the operation itself holds of what is replaced.
    beside: usize,
    /// The most bytes kept, those just read aside.
    maximum: usize,
    /// Whether the policy permits to read the source again for what follows
    /// the replaced range. `None` when the output does not allow it: the range
    /// is written before a changed source is noticed.
    replay: Option<StreamingSourceReplay>,
}

/// How far the reading is with the replaced range.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Replaced {
    NotMet,
    Started,
    /// Everything that follows is kept.
    Ended,
    /// What follows did not fit; the source is read again.
    Dropped,
}

impl<'s> Copying<'s> {
    /// `replay` is `None` if nothing of the range may be written unless the
    /// operation succeeds.
    pub(crate) fn of(
        output: StreamedOutput<'s>,
        maximum: usize,
        replay: Option<StreamingSourceReplay>,
    ) -> Option<Self> {
        match output {
            StreamedOutput::Observed(sink) => Some(Self::observed(sink, maximum)),
            StreamedOutput::Staged(sink) => Some(Self::staged(sink, maximum, replay)),
            StreamedOutput::Edit => None,
        }
    }

    /// Writes nothing until [`finish`](Self::finish), so the whole document
    /// without the replaced range has to fit in `maximum` bytes.
    fn observed(sink: &'s mut dyn DocumentSink, maximum: usize) -> Self {
        Self {
            sink,
            observed: true,
            before: Vec::new(),
            #[cfg(feature = "xmlenc")]
            replacement: Vec::new(),
            #[cfg(feature = "xmlenc")]
            rest: None,
            held: Vec::new(),
            start: 0,
            replaced: Replaced::NotMet,
            beside: 0,
            maximum,
            replay: None,
        }
    }

    /// Writes the document up to the replaced range while it is read. What
    /// follows the range has to fit in `maximum` bytes, unless `replay`
    /// permits another reading.
    fn staged(
        sink: &'s mut dyn DocumentSink,
        maximum: usize,
        replay: Option<StreamingSourceReplay>,
    ) -> Self {
        Self {
            observed: false,
            replay,
            ..Self::observed(sink, maximum)
        }
    }

    /// Keeps what follows the replaced range in `rest`, not in memory.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn with_rest(mut self, rest: RecordWriter<'s>) -> Self {
        self.rest = Some(rest);
        self
    }

    pub(super) fn take(&mut self, bytes: &[u8], rereadable: bool) -> Result<(), StreamingError> {
        #[cfg(feature = "xmlenc")]
        if self.replaced == Replaced::Ended
            && let Some(rest) = &mut self.rest
        {
            return rest.push(bytes);
        }
        self.reserve(bytes.len(), rereadable)?;
        if self.replaced != Replaced::Dropped {
            self.held.extend_from_slice(bytes);
        }
        Ok(())
    }

    /// Everything before `end` was parsed.
    pub(super) fn passed(&mut self, end: u64) -> Result<(), StreamingError> {
        match self.replaced {
            Replaced::NotMet if self.observed => self.check(self.offset(end)),
            Replaced::NotMet => self.write_to(end),
            Replaced::Started => {
                self.drop_to(end);
                Ok(())
            }
            Replaced::Ended | Replaced::Dropped => Ok(()),
        }
    }

    /// The replaced range starts at `place`, which was not passed yet.
    pub(super) fn replaced_from(&mut self, place: u64) -> Result<(), StreamingError> {
        debug_assert!(self.replaced == Replaced::NotMet, "one range is replaced");
        self.replaced = Replaced::Started;
        if !self.observed {
            return self.write_to(place);
        }
        let rest = self.held.split_off(self.offset(place));
        self.before = mem::replace(&mut self.held, rest);
        self.start = place;
        self.check(self.before.len())
    }

    /// The operation holds `bytes` more of what is replaced.
    #[cfg(feature = "xmlenc")]
    pub(super) fn holds_replaced(&mut self, bytes: usize) -> Result<(), StreamingError> {
        self.beside += bytes;
        self.check(self.before.len())
    }

    /// Puts `bytes` next in the place of the range, which was started.
    #[cfg(feature = "xmlenc")]
    pub(super) fn replace_with(&mut self, bytes: &[u8]) -> Result<(), StreamingError> {
        debug_assert!(self.replaced == Replaced::Started, "the range was started");
        if !self.observed {
            return write(self.sink, bytes);
        }
        self.holds_replaced(bytes.len())?;
        self.replacement.extend_from_slice(bytes);
        Ok(())
    }

    /// The replaced range ends at `end`, which was not passed yet.
    pub(super) fn replaced_to(&mut self, end: u64, rereadable: bool) -> Result<(), StreamingError> {
        debug_assert!(self.replaced == Replaced::Started, "the range was started");
        self.drop_to(end);
        self.replaced = Replaced::Ended;
        #[cfg(feature = "xmlenc")]
        if let Some(rest) = &mut self.rest {
            return rest.push(&mem::take(&mut self.held));
        }
        self.reserve(0, rereadable)
    }

    /// Makes sure that `more` bytes after the replaced range fit, or that they
    /// need not.
    fn reserve(&mut self, more: usize, rereadable: bool) -> Result<(), StreamingError> {
        if self.replaced != Replaced::Ended {
            return Ok(());
        }
        let fits = self.check(self.before.len() + self.held.len() + more);
        let (Err(_), Some(replay)) = (&fits, self.replay) else {
            return fits;
        };
        permit_rereading(replay, self.maximum, rereadable)?;
        self.replaced = Replaced::Dropped;
        self.held = Vec::new();
        Ok(())
    }

    fn check(&self, kept: usize) -> Result<(), StreamingError> {
        if kept + self.beside <= self.maximum {
            return Ok(());
        }
        Err(PolicyViolation::ResourceLimitExceeded {
            resource: resource_name::STREAMED_PREFIX_BYTES,
            maximum: self.maximum,
        }
        .into())
    }

    /// Where the byte `place` of the document is in `held`.
    fn offset(&self, place: u64) -> usize {
        usize::try_from(place - self.start).expect("the byte is held")
    }

    fn write_to(&mut self, end: u64) -> Result<(), StreamingError> {
        let length = self.offset(end);
        write(self.sink, &self.held[..length])?;
        self.drop_to(end);
        Ok(())
    }

    /// Whether the source has to be read again to [`finish`](Self::finish).
    pub(crate) fn rereads(&self) -> bool {
        self.replaced == Replaced::Dropped
    }

    fn drop_to(&mut self, end: u64) {
        self.held.drain(..self.offset(end));
        self.start = end;
    }

    /// Writes what is held with `replacement` in the place of the replaced
    /// range, after what was put there. Returns the sink if the bytes that
    /// follow it are not held.
    pub(crate) fn finish(
        self,
        replacement: &[u8],
    ) -> Result<Option<&'s mut dyn DocumentSink>, StreamingError> {
        write(self.sink, &self.before)?;
        #[cfg(feature = "xmlenc")]
        write(self.sink, &self.replacement)?;
        write(self.sink, replacement)?;
        write(self.sink, &self.held)?;
        Ok((self.replaced == Replaced::Dropped).then_some(self.sink))
    }

    /// The copy when only the content of the range is missing. The document
    /// was read to its end.
    #[cfg(feature = "xmlenc")]
    pub(crate) fn ready(self) -> Result<ReadyCopy<'s>, StreamingError> {
        debug_assert!(
            self.replaced == Replaced::Ended,
            "what follows the range is held"
        );
        Ok(ReadyCopy {
            sink: self.sink,
            before: self.before,
            held: self.held,
            rest: self.rest.map(RecordWriter::finish).transpose()?,
        })
    }
}

/// A copy that is written as soon as the replacement is known.
#[cfg(feature = "xmlenc")]
pub(crate) struct ReadyCopy<'s> {
    sink: &'s mut dyn DocumentSink,
    before: Vec<u8>,
    held: Vec<u8>,
    rest: Option<StoredPart<'s>>,
}

#[cfg(feature = "xmlenc")]
impl ReadyCopy<'_> {
    /// The work that [`finish`](Self::finish) takes.
    pub(crate) fn finishing_work(&self) -> u64 {
        self.rest.as_ref().map_or(0, StoredPart::reading_work)
    }

    /// Writes what precedes the replacement, then `bytes` as its next part.
    pub(crate) fn put(&mut self, bytes: &[u8]) -> Result<(), StreamingError> {
        write(self.sink, &mem::take(&mut self.before))?;
        write(self.sink, bytes)
    }

    /// Writes what follows the replacement, all of which was put.
    pub(crate) fn finish(mut self) -> Result<(), StreamingError> {
        let held = mem::take(&mut self.held);
        self.put(&held)?;
        if let Some(rest) = &mut self.rest {
            let mut rest = rest.reading();
            while let Some(piece) = rest.next_piece()? {
                write(self.sink, piece)?;
            }
        }
        Ok(())
    }
}

pub(super) fn write(sink: &mut dyn DocumentSink, bytes: &[u8]) -> Result<(), StreamingError> {
    if bytes.is_empty() {
        return Ok(());
    }
    sink.write_bytes(bytes).map_err(StreamingError::Destination)
}
