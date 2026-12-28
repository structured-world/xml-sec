//! Copies the bytes of a document while it is read, for an output that has a
//! signature added to it.

use alloc::vec::Vec;
use core::ops::Range;

use super::DocumentSink;
use super::error::StreamingError;
use super::operation::permit_rereading;
use crate::policy::{PolicyViolation, StreamingSourceReplay, resource_name};

/// What is copied of one reading, and where it goes.
pub(crate) struct Copying<'s> {
    sink: &'s mut dyn DocumentSink,
    /// Nothing may be written before the whole output is known.
    observed: bool,
    /// The bytes read but not written.
    held: Vec<u8>,
    /// Where `held` starts in the document.
    start: u64,
    /// The bytes from here on are held to the end, up to `maximum`.
    place: Option<u64>,
    maximum: usize,
    replay: StreamingSourceReplay,
    /// The bytes after the place did not fit; the source is read again.
    dropped: bool,
}

impl<'s> Copying<'s> {
    /// Writes nothing until [`finish`](Self::finish), so the whole document
    /// has to fit in `maximum` bytes.
    pub(crate) fn observed(sink: &'s mut dyn DocumentSink, maximum: usize) -> Self {
        Self {
            sink,
            observed: true,
            held: Vec::new(),
            start: 0,
            place: Some(0),
            maximum,
            replay: StreamingSourceReplay::Forbid,
            dropped: false,
        }
    }

    /// Writes the document up to the place while it is read. What follows
    /// has to fit in `maximum` bytes, unless `replay` permits another reading.
    pub(crate) fn staged(
        sink: &'s mut dyn DocumentSink,
        maximum: usize,
        replay: StreamingSourceReplay,
    ) -> Self {
        Self {
            observed: false,
            place: None,
            replay,
            ..Self::observed(sink, maximum)
        }
    }

    pub(super) fn take(&mut self, bytes: &[u8], rereadable: bool) -> Result<(), StreamingError> {
        self.reserve(bytes.len(), rereadable)?;
        if !self.dropped {
            self.held.extend_from_slice(bytes);
        }
        Ok(())
    }

    /// Everything before `end` was parsed.
    pub(super) fn passed(&mut self, end: u64) -> Result<(), StreamingError> {
        if self.observed || self.dropped {
            return Ok(());
        }
        self.write_to(self.place.map_or(end, |place| place.min(end)))
    }

    /// The signature is added at `place`, which was not passed yet.
    pub(super) fn keep_from(&mut self, place: u64, rereadable: bool) -> Result<(), StreamingError> {
        if self.observed {
            return Ok(());
        }
        self.place = Some(place);
        self.reserve(0, rereadable)
    }

    /// Makes sure that `more` bytes fit, or that they need not.
    fn reserve(&mut self, more: usize, rereadable: bool) -> Result<(), StreamingError> {
        let Some(place) = self.place.filter(|_| !self.dropped) else {
            return Ok(());
        };
        let kept = self.held.len() - self.offset(place);
        if kept <= self.maximum && more <= self.maximum - kept {
            return Ok(());
        }
        if self.observed {
            return Err(PolicyViolation::ResourceLimitExceeded {
                resource: resource_name::STREAMED_PREFIX_BYTES,
                maximum: self.maximum,
            }
            .into());
        }
        permit_rereading(self.replay, self.maximum, rereadable)?;
        self.write_to(place)?;
        self.dropped = true;
        self.held = Vec::new();
        Ok(())
    }

    /// Where the byte `place` of the document is in `held`.
    fn offset(&self, place: u64) -> usize {
        usize::try_from(place - self.start).expect("the byte is held")
    }

    fn write_to(&mut self, end: u64) -> Result<(), StreamingError> {
        let length = self.offset(end);
        if length > 0 {
            write(self.sink, &self.held[..length])?;
            self.held.drain(..length);
            self.start = end;
        }
        Ok(())
    }

    /// Whether the source has to be read again to [`finish`](Self::finish).
    pub(crate) fn rereads(&self) -> bool {
        self.dropped
    }

    /// Writes what is held with `replacement` in the place of `range`, which
    /// starts at the place kept from. Returns the sink if the bytes from the
    /// end of `range` on are not held.
    pub(crate) fn finish(
        self,
        range: &Range<u64>,
        replacement: &[u8],
    ) -> Result<Option<&'s mut dyn DocumentSink>, StreamingError> {
        if self.dropped {
            write(self.sink, replacement)?;
            return Ok(Some(self.sink));
        }
        let before = &self.held[..self.offset(range.start)];
        let after = &self.held[self.offset(range.end)..];
        for bytes in [before, replacement, after] {
            write(self.sink, bytes)?;
        }
        Ok(None)
    }
}

pub(super) fn write(sink: &mut dyn DocumentSink, bytes: &[u8]) -> Result<(), StreamingError> {
    if bytes.is_empty() {
        return Ok(());
    }
    sink.write_bytes(bytes).map_err(StreamingError::Destination)
}
