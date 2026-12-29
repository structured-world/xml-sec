//! The text of a `CipherValue` as its plaintext arrives.

use structured_base64::STANDARD;

use super::super::{BoundEncryption, XmlEncError};
use crate::document::StreamingWork;
use crate::policy::{PolicyViolation, resource_name};
use crate::provider::{
    EncryptionState, MAX_ENCRYPTION_OVERHEAD, ProviderError, ProviderOperation,
    unaccounted_execution,
};
use crate::xmlenc::{ChaChaParametersRef, DataEncryptionAlgorithm};

/// How much plaintext is encrypted at once, unless less is left.
const PIECE: usize = 8 * 1024;

pub(super) struct Sealing<'p> {
    state: Box<dyn EncryptionState + 'p>,
    algorithm: DataEncryptionAlgorithm,
    work: StreamingWork,
    /// The most plaintext octets, and how many there were.
    maximum: usize,
    taken: usize,
    /// The plaintext that is not encrypted yet.
    plaintext: Vec<u8>,
    /// How many octets of ciphertext there were.
    returned: usize,
    /// The ciphertext that is not encoded yet.
    ciphertext: Vec<u8>,
    encoded: Vec<u8>,
}

impl<'p> Sealing<'p> {
    pub(super) fn begin(
        bound: &'p BoundEncryption<'_>,
        key: &[u8],
        parameters: Option<ChaChaParametersRef<'_>>,
        work: &StreamingWork,
    ) -> Result<Self, XmlEncError> {
        // One state lives per operation, and an allocator refusal is typed.
        let memory = unaccounted_execution();
        Ok(Self {
            state: bound
                .provider
                .begin_encryption(bound.algorithm, key, parameters, &memory)?,
            algorithm: bound.algorithm,
            work: work.clone(),
            maximum: bound.policy.resources.max_encryption_plaintext_bytes,
            taken: 0,
            plaintext: Vec::new(),
            returned: 0,
            ciphertext: Vec::new(),
            encoded: Vec::new(),
        })
    }

    /// Takes the next characters of the plaintext.
    pub(super) fn take(&mut self, text: &str) -> Result<(), XmlEncError> {
        if text.len() > self.maximum - self.taken {
            return Err(PolicyViolation::ResourceLimitExceeded {
                resource: resource_name::ENCRYPTION_PLAINTEXT_BYTES,
                maximum: self.maximum,
            }
            .into());
        }
        self.taken += text.len();
        self.plaintext.extend_from_slice(text.as_bytes());
        Ok(())
    }

    /// Whether enough was taken to go on with [`Self::ready`].
    pub(super) fn is_due(&self) -> bool {
        self.plaintext.len() >= PIECE
    }

    /// Encrypts what was taken and returns the text that is complete.
    pub(super) fn ready(&mut self) -> Result<&str, XmlEncError> {
        self.encrypt()?;
        // RFC 4648 section 4: groups of three octets are encoded on their own.
        // https://www.rfc-editor.org/rfc/rfc4648.html#section-4
        self.encode(self.ciphertext.len() / 3 * 3)
    }

    /// Ends the plaintext and returns the rest of the text.
    pub(super) fn finish(&mut self) -> Result<&str, XmlEncError> {
        self.encrypt()?;
        let mut rest = [0; MAX_ENCRYPTION_OVERHEAD];
        let written = self.state.finalize(&mut rest)?;
        let start = self.ciphertext.len();
        self.ciphertext.extend_from_slice(&rest);
        self.returned_octets(written, start, rest.len())?;
        let expected = self.algorithm.ciphertext_len_for_plaintext(self.taken);
        if expected != Some(self.returned) {
            return Err(wrong_length(expected.unwrap_or(usize::MAX), self.returned));
        }
        self.encode(self.ciphertext.len())
    }

    fn encrypt(&mut self) -> Result<(), XmlEncError> {
        self.work.charge(self.plaintext.len())?;
        let start = self.ciphertext.len();
        let room = self.plaintext.len() + MAX_ENCRYPTION_OVERHEAD;
        self.ciphertext.resize(start + room, 0);
        let written = self
            .state
            .update(&self.plaintext, &mut self.ciphertext[start..])?;
        self.plaintext.clear();
        self.returned_octets(written, start, room)
    }

    /// Keeps the `written` octets from `start` on, for which there was `room`.
    fn returned_octets(
        &mut self,
        written: usize,
        start: usize,
        room: usize,
    ) -> Result<(), XmlEncError> {
        if written > room {
            return Err(wrong_length(room, written));
        }
        self.ciphertext.truncate(start + written);
        self.returned += written;
        Ok(())
    }

    fn encode(&mut self, octets: usize) -> Result<&str, XmlEncError> {
        self.encoded.resize(octets.div_ceil(3) * 4, 0);
        let length = STANDARD
            .encode_slice(&self.ciphertext[..octets], &mut self.encoded)
            .map_err(|error| XmlEncError::XmlSerialize(error.to_string()))?;
        self.ciphertext.drain(..octets);
        self.work.charge(length)?;
        core::str::from_utf8(&self.encoded[..length])
            .map_err(|error| XmlEncError::XmlSerialize(error.to_string()))
    }
}

fn wrong_length(expected: usize, actual: usize) -> XmlEncError {
    ProviderError::InvalidOutputSize {
        operation: ProviderOperation::Encrypt,
        expected,
        actual,
    }
    .into()
}
