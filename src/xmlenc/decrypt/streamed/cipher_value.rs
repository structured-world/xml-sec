//! Decodes a `CipherValue` while its text is read.

use std::vec::Vec;

use crate::policy::{PolicyViolation, resource_name};
use crate::xmlenc::XmlEncError;
use crate::xmlenc::types::MAX_CIPHER_VALUE_BASE64_LEN;

/// How many characters are decoded at once: whole quartets.
const CHUNK: usize = 4096;

/// The octets of one `CipherValue`, which no plaintext is made of before the
/// document was read to its end.
pub(super) struct CipherValue {
    /// Characters not decoded yet, less than a chunk of them.
    encoded: Vec<u8>,
    /// How many characters there were, white space aside.
    length: usize,
    /// The value has had its padding.
    padded: bool,
    octets: Vec<u8>,
    maximum: usize,
}

impl CipherValue {
    /// A value of which at most `maximum` octets are held.
    pub(super) fn new(maximum: usize) -> Self {
        Self {
            encoded: Vec::new(),
            length: 0,
            padded: false,
            octets: Vec::new(),
            maximum,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.octets.len()
    }

    /// Takes the text that comes next.
    pub(super) fn push(&mut self, text: &str) -> Result<(), XmlEncError> {
        // XSD 1.0 section 3.2.16 permits only XML white space in base64Binary.
        // https://www.w3.org/TR/2004/REC-xmlschema-2-20041028/#base64Binary
        let runs = text
            .as_bytes()
            .split(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
        for mut run in runs {
            if run.len() > MAX_CIPHER_VALUE_BASE64_LEN - self.length {
                return Err(refused("maximum allowed base64 length"));
            }
            self.length += run.len();
            while !run.is_empty() {
                let (taken, rest) = run.split_at(run.len().min(CHUNK - self.encoded.len()));
                self.encoded.extend_from_slice(taken);
                run = rest;
                if self.encoded.len() == CHUNK {
                    self.decode()?;
                }
            }
        }
        Ok(())
    }

    /// Takes note that the value ends here.
    pub(super) fn end(&mut self) -> Result<(), XmlEncError> {
        if !self.length.is_multiple_of(4) {
            return Err(if self.has_foreign() {
                self.malformed()
            } else {
                refused("invalid base64 length")
            });
        }
        self.decode()
    }

    /// The octets of the value, which has ended.
    pub(super) fn into_octets(self) -> Vec<u8> {
        self.octets
    }

    /// Decodes the characters held, which are whole quartets.
    fn decode(&mut self) -> Result<(), XmlEncError> {
        let Some(last) = self.encoded.last() else {
            return Ok(());
        };
        if self.padded {
            return Err(refused("invalid base64 padding"));
        }
        self.padded = *last == b'=';
        let mut decoded = [0; CHUNK / 4 * 3];
        let length = structured_base64::STANDARD
            .decode_slice(&self.encoded, &mut decoded)
            .map_err(|_| self.malformed())?;
        self.encoded.clear();
        self.hold(&decoded[..length])
    }

    fn has_foreign(&self) -> bool {
        let foreign = |byte: &u8| !byte.is_ascii_alphanumeric() && !b"+/=".contains(byte);
        self.encoded.iter().any(foreign)
    }

    fn malformed(&self) -> XmlEncError {
        refused(if self.has_foreign() {
            "invalid base64 character or XML whitespace"
        } else {
            "invalid base64 padding or trailing bits"
        })
    }

    fn hold(&mut self, decoded: &[u8]) -> Result<(), XmlEncError> {
        let held = self.octets.len();
        if decoded.len() > self.maximum - held {
            return Err(PolicyViolation::ResourceLimitExceeded {
                resource: resource_name::STREAMED_PREFIX_BYTES,
                maximum: self.maximum,
            }
            .into());
        }
        let needed = held + decoded.len();
        if needed > self.octets.capacity() {
            // Doubled as usual, but never past what may be held.
            let capacity = needed.max(held * 2).min(self.maximum);
            self.octets.reserve_exact(capacity - held);
        }
        self.octets.extend_from_slice(decoded);
        Ok(())
    }
}

fn refused(reason: &str) -> XmlEncError {
    XmlEncError::Base64(format!("CipherValue: {reason}"))
}

#[cfg(test)]
mod tests;
