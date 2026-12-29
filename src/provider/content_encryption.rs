//! `XMLEnc` content encryption with the framing of each algorithm, for a
//! plaintext given whole or in pieces.

use aes::cipher::{Array, Block, BlockCipherEncrypt, BlockModeEncrypt, InnerIvInit, KeyInit};
use alloc::{boxed::Box, vec, vec::Vec};
use structured_asn1::aead::{Algorithm, Error, Seal};
use structured_asn1::memory::Memory;
use zeroize::Zeroizing;

use super::{
    CryptoProvider, EncryptionState, MAX_ENCRYPTION_OVERHEAD, ProviderError, ProviderInputError,
    charged_encryption_state,
};

/// The largest block of a cipher that CBC is used with.
const MAX_BLOCK: usize = 16;

fn initialization(what: &'static str) -> ProviderError {
    ProviderError::InvalidInput(ProviderInputError::PrimitiveInitialization(what))
}

/// The part of `ciphertext` that takes `needed` octets.
fn room(ciphertext: &mut [u8], needed: usize) -> Result<&mut [u8], ProviderError> {
    ciphertext
        .get_mut(..needed)
        .ok_or(initialization("ciphertext buffer"))
}

/// What becomes of the state of the selected algorithm.
pub(super) trait Begun<'p> {
    type Output;

    fn begun(self, state: impl EncryptionState + 'p) -> Result<Self::Output, ProviderError>;
}

/// Encrypts this whole plaintext.
pub(super) struct Whole<'a>(pub(super) &'a [u8]);

impl<'p> Begun<'p> for Whole<'_> {
    type Output = Vec<u8>;

    fn begun(self, mut state: impl EncryptionState + 'p) -> Result<Vec<u8>, ProviderError> {
        let Self(plaintext) = self;
        let length = plaintext
            .len()
            .checked_add(MAX_ENCRYPTION_OVERHEAD)
            .ok_or(initialization("ciphertext length"))?;
        let mut ciphertext = vec![0; length];
        let written = state.update(plaintext, &mut ciphertext)?;
        let mut rest = [0; MAX_ENCRYPTION_OVERHEAD];
        let remaining = state.finalize(&mut rest)?;
        ciphertext.truncate(written);
        ciphertext.extend_from_slice(&rest[..remaining]);
        Ok(ciphertext)
    }
}

/// Keeps the state for a plaintext in pieces, under this account.
pub(super) struct InPieces<'a>(pub(super) &'a Memory);

impl<'p> Begun<'p> for InPieces<'_> {
    type Output = Box<dyn EncryptionState + 'p>;

    fn begun(self, state: impl EncryptionState + 'p) -> Result<Self::Output, ProviderError> {
        charged_encryption_state(state, self.0)
    }
}

/// XML Encryption 1.1 section 5.2: the initialization vector, then the
/// blocks. The last octet of the padding is its length, the others are
/// arbitrary (section 5.2.1).
/// <https://www.w3.org/TR/xmlenc-core1/#sec-Alg-Block>
pub(super) struct Cbc<'p, C: BlockCipherEncrypt> {
    provider: &'p dyn CryptoProvider,
    encryptor: cbc::Encryptor<C>,
    /// The initialization vector until it is written, then the plaintext that
    /// does not fill a block.
    pending: Zeroizing<[u8; MAX_BLOCK]>,
    used: usize,
    started: bool,
}

impl<'p, C: BlockCipherEncrypt + KeyInit> Cbc<'p, C> {
    pub(super) fn begin(
        provider: &'p dyn CryptoProvider,
        key: &[u8],
    ) -> Result<Self, ProviderError> {
        let mut pending = Zeroizing::new([0; MAX_BLOCK]);
        let vector = &mut pending[..C::block_size()];
        provider.fill_random(vector)?;
        let cipher = C::new_from_slice(key).map_err(|_| initialization("CBC key"))?;
        let encryptor = cbc::Encryptor::inner_iv_slice_init(cipher, vector)
            .map_err(|_| initialization("CBC initialization vector"))?;
        Ok(Self {
            provider,
            encryptor,
            pending,
            used: 0,
            started: false,
        })
    }
}

impl<C: BlockCipherEncrypt> Cbc<'_, C> {
    /// Writes the initialization vector, unless it was written.
    fn start(&mut self, ciphertext: &mut [u8]) -> usize {
        if self.started {
            return 0;
        }
        self.started = true;
        let block = C::block_size();
        ciphertext[..block].copy_from_slice(&self.pending[..block]);
        block
    }

    /// Encrypts whole blocks into as many octets.
    fn blocks(&mut self, plaintext: &[Block<C>], ciphertext: &mut [u8]) {
        let (blocks, _) = Array::slice_as_chunks_mut(ciphertext);
        self.encryptor
            .encrypt_blocks_b2b(plaintext, blocks)
            .expect("as many blocks go in as come out");
    }
}

impl<C: BlockCipherEncrypt> EncryptionState for Cbc<'_, C> {
    fn update(
        &mut self,
        mut plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, ProviderError> {
        let block = C::block_size();
        let vector = if self.started { 0 } else { block };
        let whole = (self.used + plaintext.len()) / block * block;
        let ciphertext = room(ciphertext, vector + whole)?;
        let mut written = self.start(ciphertext);
        if self.used > 0 {
            let taken = plaintext.len().min(block - self.used);
            let (filling, rest) = plaintext.split_at(taken);
            self.pending[self.used..self.used + taken].copy_from_slice(filling);
            self.used += taken;
            plaintext = rest;
            if self.used < block {
                return Ok(written);
            }
            let filled = self.pending.clone();
            let (filled, _) = Array::slice_as_chunks(&filled[..block]);
            self.blocks(filled, &mut ciphertext[written..written + block]);
            written += block;
        }
        let (blocks, rest) = Array::slice_as_chunks(plaintext);
        self.blocks(blocks, &mut ciphertext[written..]);
        self.pending[..rest.len()].copy_from_slice(rest);
        self.used = rest.len();
        Ok(ciphertext.len())
    }

    fn finalize(
        &mut self,
        ciphertext: &mut [u8; MAX_ENCRYPTION_OVERHEAD],
    ) -> Result<usize, ProviderError> {
        let block = C::block_size();
        let written = self.start(ciphertext);
        let mut last = self.pending.clone();
        self.provider.fill_random(&mut last[self.used..block - 1])?;
        last[block - 1] = u8::try_from(block - self.used).expect("a block is shorter than 256");
        let (last, _) = Array::slice_as_chunks(&last[..block]);
        self.blocks(last, &mut ciphertext[written..written + block]);
        Ok(written + block)
    }
}

/// AES-GCM and ChaCha20-Poly1305: the ciphertext, then the tag.
pub(super) struct Aead {
    seal: Option<Seal>,
    /// The nonce, until it is written before the ciphertext.
    nonce: Option<[u8; 12]>,
}

impl Aead {
    /// XML Encryption 1.1 section 5.2.4: the nonce goes before the ciphertext.
    /// <https://www.w3.org/TR/xmlenc-core1/#sec-AES-GCM>
    pub(super) fn gcm(
        provider: &dyn CryptoProvider,
        algorithm: Algorithm,
        key: &[u8],
    ) -> Result<Self, ProviderError> {
        let mut nonce = [0; 12];
        provider.fill_random(&mut nonce)?;
        Ok(Self {
            nonce: Some(nonce),
            ..Self::chacha(algorithm, key, &nonce, &[])?
        })
    }

    /// The nonce is a parameter of the method, not a part of the ciphertext.
    pub(super) fn chacha(
        algorithm: Algorithm,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
    ) -> Result<Self, ProviderError> {
        Ok(Self {
            seal: Some(Seal::begin(algorithm, key, nonce, aad).map_err(refused)?),
            nonce: None,
        })
    }

    fn start(&mut self, ciphertext: &mut [u8]) -> usize {
        self.nonce.take().map_or(0, |nonce| {
            ciphertext[..nonce.len()].copy_from_slice(&nonce);
            nonce.len()
        })
    }
}

fn refused(error: Error) -> ProviderError {
    initialization(match error {
        Error::InvalidKeyLength => "AEAD key",
        Error::LengthLimit => "AEAD message length",
        _ => "AEAD",
    })
}

impl EncryptionState for Aead {
    fn update(&mut self, plaintext: &[u8], ciphertext: &mut [u8]) -> Result<usize, ProviderError> {
        let nonce = self.nonce.map_or(0, |nonce| nonce.len());
        let ciphertext = room(ciphertext, nonce + plaintext.len())?;
        let written = self.start(ciphertext);
        self.seal
            .as_mut()
            .ok_or(initialization("finished encryption"))?
            .update_into(plaintext, &mut ciphertext[written..])
            .map_err(refused)?;
        Ok(ciphertext.len())
    }

    fn finalize(
        &mut self,
        ciphertext: &mut [u8; MAX_ENCRYPTION_OVERHEAD],
    ) -> Result<usize, ProviderError> {
        let written = self.start(ciphertext);
        let tag = self
            .seal
            .take()
            .ok_or(initialization("finished encryption"))?
            .finalize();
        let end = written + tag.len();
        ciphertext[written..end].copy_from_slice(&tag);
        Ok(end)
    }
}
