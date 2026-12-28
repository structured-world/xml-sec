//! Where the bytes of a streamed document come from.

use alloc::boxed::Box;

/// Why a source could not supply a document.
pub type SourceError = Box<dyn core::error::Error + Send + Sync>;

/// Supplies the bytes of one document in order.
///
/// With the `std` feature every [`std::io::Read`] is one.
pub trait DocumentSource {
    /// Writes the bytes that come next to the start of `buffer` and returns
    /// how many there are; none are left when it returns 0.
    ///
    /// # Errors
    /// Returns the source's own failure, which ends the operation.
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SourceError>;
}

/// A source that can supply its document again.
///
/// With the `std` feature every [`std::io::Read`] with [`std::io::Seek`] is
/// one; its document starts at offset 0.
pub trait RereadableSource: DocumentSource {
    /// Goes back to the first byte of the document.
    ///
    /// # Errors
    /// Returns the source's own failure, which ends the operation.
    fn restart(&mut self) -> Result<(), SourceError>;
}

#[cfg(feature = "std")]
impl<R: std::io::Read> DocumentSource for R {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SourceError> {
        loop {
            match std::io::Read::read(self, buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                result => return result.map_err(Into::into),
            }
        }
    }
}

#[cfg(feature = "std")]
impl<R: std::io::Read + std::io::Seek> RereadableSource for R {
    fn restart(&mut self) -> Result<(), SourceError> {
        self.rewind().map_err(Into::into)
    }
}

/// A document to process while it is read, and whether it can be read twice.
///
/// Its bytes are read once. A signature that follows what it signs needs the
/// earlier bytes again: they are held up to
/// [`max_streamed_prefix_bytes`](crate::policy::ResourcePolicy::max_streamed_prefix_bytes),
/// and beyond that only a [`Rereadable`](Self::Rereadable) source under a
/// policy that permits
/// [`StreamingSourceReplay::AllowOnce`](crate::policy::StreamingSourceReplay::AllowOnce)
/// is read a second time.
pub enum StreamedInput<'s> {
    /// A document that can be read once, such as one received from a network.
    Once(&'s mut dyn DocumentSource),
    /// A document that can be read again, such as a file.
    Rereadable(&'s mut dyn RereadableSource),
}

#[cfg(feature = "xml-backend-xmloxide")]
impl<'s> StreamedInput<'s> {
    /// The same source for a shorter time.
    pub(crate) fn within<'t>(self) -> StreamedInput<'t>
    where
        's: 't,
    {
        match self {
            Self::Once(source) => StreamedInput::Once(source),
            Self::Rereadable(source) => StreamedInput::Rereadable(source),
        }
    }

    pub(crate) fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SourceError> {
        match self {
            Self::Once(source) => source.read(buffer),
            Self::Rereadable(source) => source.read(buffer),
        }
    }
}

impl core::fmt::Debug for StreamedInput<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::Once(_) => "Once",
            Self::Rereadable(_) => "Rereadable",
        })
    }
}
