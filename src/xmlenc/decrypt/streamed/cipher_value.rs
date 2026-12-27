//! Decodes a `CipherValue` while its text is read.

use core::mem;
use std::{boxed::Box, vec::Vec};

use crate::policy::{PolicyViolation, resource_name};
use crate::xmldsig::streamed::record::{RecordWriter, StoredPart};
use crate::xmlenc::XmlEncError;
use crate::xmlenc::types::MAX_CIPHER_VALUE_BASE64_LEN;

/// How many characters are decoded at once: whole quartets.
const CHUNK: usize = 4096;
/// The most octets any algorithm adds to the plaintext: an initialization
/// vector and a block of padding.
const MAX_FRAMING: usize = 32;

/// One `CipherValue`, which no plaintext is made of before the document was
/// read to its end.
pub(super) struct CipherValue<'s> {
    /// Characters not decoded yet, less than a chunk of them.
    encoded: Vec<u8>,
    /// How many characters there were, white space aside.
    length: usize,
    max_length: usize,
    /// The value has had its padding.
    padded: bool,
    octets: Octets<'s>,
}

/// Where the octets of the value go.
enum Octets<'s> {
    Held {
        octets: Vec<u8>,
        maximum: usize,
    },
    Stored {
        octets: Box<RecordWriter<'s>>,
        length: usize,
        max_plaintext: usize,
    },
}

/// The octets of a value that has ended.
pub(super) enum Ended<'s> {
    Held(Vec<u8>),
    Stored(StoredPart<'s>),
}

impl<'s> CipherValue<'s> {
    fn new(max_length: usize, octets: Octets<'s>) -> Self {
        Self {
            encoded: Vec::new(),
            length: 0,
            max_length,
            padded: false,
            octets,
        }
    }

    /// A value of which at most `maximum` octets are held in memory.
    pub(super) fn held(maximum: usize) -> Self {
        let octets = Vec::new();
        Self::new(
            MAX_CIPHER_VALUE_BASE64_LEN,
            Octets::Held { octets, maximum },
        )
    }

    /// A value that `octets` takes, as long as at most `max_plaintext` octets
    /// of plaintext may come of it.
    pub(super) fn stored(octets: RecordWriter<'s>, max_plaintext: usize) -> Self {
        Self::new(
            usize::MAX,
            Octets::Stored {
                octets: Box::new(octets),
                length: 0,
                max_plaintext,
            },
        )
    }

    /// How many octets are held in memory.
    pub(super) fn held_len(&self) -> usize {
        match &self.octets {
            Octets::Held { octets, .. } => octets.len(),
            Octets::Stored { .. } => 0,
        }
    }

    /// Takes the text that comes next.
    pub(super) fn push(&mut self, text: &str) -> Result<(), XmlEncError> {
        // XSD 1.0 section 3.2.16 permits only XML white space in base64Binary.
        // https://www.w3.org/TR/2004/REC-xmlschema-2-20041028/#base64Binary
        let runs = text
            .as_bytes()
            .split(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
        for mut run in runs {
            if run.len() > self.max_length - self.length {
                return Err(refused("maximum allowed base64 length"));
            }
            self.length += run.len();
            while !run.is_empty() {
                if self.encoded.is_empty()
                    && let Some((chunk, rest)) = run.split_at_checked(CHUNK)
                {
                    self.decode(chunk)?;
                    run = rest;
                    continue;
                }
                let (taken, rest) = run.split_at(run.len().min(CHUNK - self.encoded.len()));
                self.encoded.extend_from_slice(taken);
                run = rest;
                if self.encoded.len() == CHUNK {
                    self.decode_held()?;
                }
            }
        }
        Ok(())
    }

    /// Takes note that the value ends here.
    pub(super) fn end(&mut self) -> Result<(), XmlEncError> {
        if !self.length.is_multiple_of(4) {
            return Err(if has_foreign(&self.encoded) {
                malformed(&self.encoded)
            } else {
                refused("invalid base64 length")
            });
        }
        self.decode_held()
    }

    /// The octets of the value, which has ended.
    pub(super) fn into_octets(self) -> Result<Ended<'s>, XmlEncError> {
        Ok(match self.octets {
            Octets::Held { octets, .. } => Ended::Held(octets),
            Octets::Stored { octets, .. } => Ended::Stored(octets.finish()?),
        })
    }

    /// Decodes the characters held.
    fn decode_held(&mut self) -> Result<(), XmlEncError> {
        let mut encoded = mem::take(&mut self.encoded);
        self.decode(&encoded)?;
        encoded.clear();
        self.encoded = encoded;
        Ok(())
    }

    /// Decodes at most a chunk of characters, which are whole quartets.
    fn decode(&mut self, encoded: &[u8]) -> Result<(), XmlEncError> {
        let Some(last) = encoded.last() else {
            return Ok(());
        };
        if self.padded {
            return Err(refused("invalid base64 padding"));
        }
        self.padded = *last == b'=';
        let mut decoded = [0; CHUNK / 4 * 3];
        let length = structured_base64::STANDARD
            .decode_slice(encoded, &mut decoded)
            .map_err(|_| malformed(encoded))?;
        self.octets.take(&decoded[..length])
    }
}

fn has_foreign(encoded: &[u8]) -> bool {
    let foreign = |byte: &u8| !byte.is_ascii_alphanumeric() && !b"+/=".contains(byte);
    encoded.iter().any(foreign)
}

fn malformed(encoded: &[u8]) -> XmlEncError {
    refused(if has_foreign(encoded) {
        "invalid base64 character or XML whitespace"
    } else {
        "invalid base64 padding or trailing bits"
    })
}

impl Octets<'_> {
    fn take(&mut self, decoded: &[u8]) -> Result<(), XmlEncError> {
        match self {
            Self::Held { octets, maximum } => {
                let held = octets.len();
                if decoded.len() > *maximum - held {
                    return Err(PolicyViolation::ResourceLimitExceeded {
                        resource: resource_name::STREAMED_PREFIX_BYTES,
                        maximum: *maximum,
                    }
                    .into());
                }
                let needed = held + decoded.len();
                if needed > octets.capacity() {
                    // Doubled as usual, but never past what may be held.
                    let capacity = needed.max(held * 2).min(*maximum);
                    octets.reserve_exact(capacity - held);
                }
                octets.extend_from_slice(decoded);
            }
            Self::Stored {
                octets,
                length,
                max_plaintext,
            } => {
                // The octets are fewer than the bytes of the document, which
                // `usize` counts. The exact check follows with the algorithm.
                *length += decoded.len();
                if length.saturating_sub(MAX_FRAMING) > *max_plaintext {
                    return Err(PolicyViolation::ResourceLimitExceeded {
                        resource: resource_name::ENCRYPTION_PLAINTEXT_BYTES,
                        maximum: *max_plaintext,
                    }
                    .into());
                }
                octets.push(decoded)?;
            }
        }
        Ok(())
    }
}

fn refused(reason: &str) -> XmlEncError {
    XmlEncError::Base64(format!("CipherValue: {reason}"))
}

#[cfg(test)]
mod tests;
