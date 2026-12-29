//! `XMLEnc` content decryption of a ciphertext that is read in pieces, more
//! than once if the algorithm authenticates it.

use aes::cipher::{
    Array, BlockCipherDecrypt, BlockModeDecrypt, InnerIvInit, KeyInit, StreamCipher,
};
use structured_asn1::aead::{Algorithm, Authenticate, Error};
use zeroize::Zeroizing;

use super::{PlaintextWorkspace, ProviderError, ProviderInputError, StoredCiphertext};

/// The longest block, nonce and tag that stand before or after the content.
const MAX_FRAME: usize = 16;
const GCM_NONCE: usize = 12;
const TAG: usize = 16;
/// How much plaintext is made at once: whole blocks of every cipher.
const PIECE: usize = 4096;

fn initialization(what: &'static str) -> ProviderError {
    ProviderError::InvalidInput(ProviderInputError::PrimitiveInitialization(what))
}

/// Reads the whole ciphertext once. Its first `lead` octets make the state
/// that takes those up to the last `tail`, which are returned with it.
fn read<S>(
    ciphertext: &mut dyn StoredCiphertext,
    lead: usize,
    tail: usize,
    begin: impl FnOnce(&[u8]) -> Result<S, ProviderError>,
    mut body: impl FnMut(&mut S, &[u8]) -> Result<(), ProviderError>,
) -> Result<(S, [u8; MAX_FRAME]), ProviderError> {
    let wrong_length = || initialization("ciphertext length");
    let mut left = ciphertext
        .length()
        .checked_sub((lead + tail) as u64)
        .ok_or_else(wrong_length)?;
    let mut first = [0; MAX_FRAME];
    let mut filled = 0;
    let mut last = [0; MAX_FRAME];
    let mut ended = 0;
    let mut begin = Some(begin);
    let mut state = None;
    ciphertext.restart()?;
    while let Some(mut piece) = ciphertext.next_piece()? {
        if begin.is_some() {
            let (taken, rest) = piece.split_at(piece.len().min(lead - filled));
            first[filled..filled + taken.len()].copy_from_slice(taken);
            filled += taken.len();
            piece = rest;
            if let Some(begin) = begin.take_if(|_| filled == lead) {
                state = Some(begin(&first[..lead])?);
            }
        }
        if let Some(state) = &mut state
            && left > 0
            && !piece.is_empty()
        {
            let taken = usize::try_from(left).map_or(piece.len(), |left| left.min(piece.len()));
            let (taken, rest) = piece.split_at(taken);
            body(state, taken)?;
            left -= taken.len() as u64;
            piece = rest;
        }
        if piece.len() > tail - ended {
            return Err(wrong_length());
        }
        last[ended..ended + piece.len()].copy_from_slice(piece);
        ended += piece.len();
    }
    if left > 0 || ended < tail || filled < lead {
        return Err(wrong_length());
    }
    let state = match (state, begin) {
        (Some(state), _) => state,
        // An empty ciphertext that nothing stands before has no pieces.
        (None, Some(begin)) => begin(&[])?,
        (None, None) => unreachable!("the state was made where `begin` was taken"),
    };
    Ok((state, last))
}

fn refused(error: Error) -> ProviderError {
    match error {
        Error::TagMismatch | Error::ReplayLength | Error::ReplayMismatch => {
            ProviderError::AuthenticationFailed
        }
        Error::InvalidKeyLength => initialization("AEAD key"),
        Error::LengthLimit => initialization("AEAD message length"),
        Error::OutputLength => initialization("AEAD output length"),
    }
}

/// XML Encryption 1.1 section 5.2.4: the nonce goes before the ciphertext and
/// the tag after it.
/// <https://www.w3.org/TR/xmlenc-core1/#sec-AES-GCM>
pub(super) fn gcm(
    algorithm: Algorithm,
    key: &[u8],
    ciphertext: &mut dyn StoredCiphertext,
    plaintext: &mut dyn PlaintextWorkspace,
) -> Result<(), ProviderError> {
    if ciphertext.length() < (GCM_NONCE + TAG) as u64 {
        return Err(ProviderError::InvalidInput(
            ProviderInputError::AesGcmFraming,
        ));
    }
    aead(
        GCM_NONCE,
        |nonce| {
            let nonce = nonce
                .try_into()
                .map_err(|_| initialization("AES-GCM nonce"))?;
            Authenticate::begin(algorithm, key, nonce, &[]).map_err(refused)
        },
        ciphertext,
        plaintext,
    )
}

/// The nonce is a parameter of the method, not a part of the ciphertext.
pub(super) fn chacha_poly(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &mut dyn StoredCiphertext,
    plaintext: &mut dyn PlaintextWorkspace,
) -> Result<(), ProviderError> {
    if ciphertext.length() < TAG as u64 {
        return Err(initialization("ChaCha20-Poly1305 framing"));
    }
    aead(
        0,
        |_| Authenticate::begin(Algorithm::ChaCha20Poly1305, key, nonce, aad).map_err(refused),
        ciphertext,
        plaintext,
    )
}

/// Makes no plaintext before the tag was checked, and checks it again over
/// what the plaintext was made of.
fn aead(
    lead: usize,
    begin: impl FnOnce(&[u8]) -> Result<Authenticate, ProviderError>,
    ciphertext: &mut dyn StoredCiphertext,
    plaintext: &mut dyn PlaintextWorkspace,
) -> Result<(), ProviderError> {
    let (authenticated, tag) = read(ciphertext, lead, TAG, begin, |state, piece| {
        state.update(piece).map_err(refused)
    })?;
    let decrypt = authenticated.finalize(&tag).map_err(refused)?;
    let mut buffer = Zeroizing::new([0; PIECE]);
    let (decrypt, _) = read(
        ciphertext,
        lead,
        TAG,
        |_| Ok(decrypt),
        |state, piece| {
            for piece in piece.chunks(PIECE) {
                let made = &mut buffer[..piece.len()];
                state.update_into(piece, made).map_err(refused)?;
                plaintext.write(made)?;
            }
            Ok(())
        },
    )?;
    decrypt.finalize().map_err(refused)
}

/// Applies a key stream, which authenticates nothing.
pub(super) fn stream(
    mut cipher: impl StreamCipher,
    ciphertext: &mut dyn StoredCiphertext,
    plaintext: &mut dyn PlaintextWorkspace,
) -> Result<(), ProviderError> {
    let exhausted = || initialization("ChaCha counter exhausted");
    let length = usize::try_from(ciphertext.length()).map_err(|_| exhausted())?;
    cipher.check_remaining(length).map_err(|_| exhausted())?;
    let mut buffer = Zeroizing::new([0; PIECE]);
    read(
        ciphertext,
        0,
        0,
        |_| Ok(()),
        |(), piece| {
            for piece in piece.chunks(PIECE) {
                let made = &mut buffer[..piece.len()];
                cipher
                    .try_apply_keystream_b2b(piece, made)
                    .map_err(|_| exhausted())?;
                plaintext.write(made)?;
            }
            Ok(())
        },
    )?;
    Ok(())
}

/// A CBC decryption with the ciphertext that does not fill a block.
struct Cbc<C: BlockCipherDecrypt> {
    decryptor: cbc::Decryptor<C>,
    pending: [u8; MAX_FRAME],
    used: usize,
}

impl<C: BlockCipherDecrypt + KeyInit> Cbc<C> {
    fn begin(key: &[u8], vector: &[u8]) -> Result<Self, ProviderError> {
        let cipher = C::new_from_slice(key).map_err(|_| initialization("AES-CBC"))?;
        let decryptor = cbc::Decryptor::inner_iv_slice_init(cipher, vector)
            .map_err(|_| initialization("AES-CBC"))?;
        Ok(Self {
            decryptor,
            pending: [0; MAX_FRAME],
            used: 0,
        })
    }

    /// Decrypts whole blocks, at most as many as `buffer` holds.
    fn blocks<'b>(&mut self, ciphertext: &[u8], buffer: &'b mut [u8]) -> &'b [u8] {
        let made = &mut buffer[..ciphertext.len()];
        let (read, _) = Array::slice_as_chunks(ciphertext);
        let (written, _) = Array::slice_as_chunks_mut(made);
        self.decryptor
            .decrypt_blocks_b2b(read, written)
            .expect("as many blocks go in as come out");
        made
    }

    fn update(
        &mut self,
        mut ciphertext: &[u8],
        buffer: &mut [u8; PIECE],
        plaintext: &mut dyn PlaintextWorkspace,
    ) -> Result<(), ProviderError> {
        let block = C::block_size();
        if self.used > 0 {
            let (filling, rest) = ciphertext.split_at(ciphertext.len().min(block - self.used));
            self.pending[self.used..self.used + filling.len()].copy_from_slice(filling);
            self.used += filling.len();
            ciphertext = rest;
            if self.used < block {
                return Ok(());
            }
            let filled = self.pending;
            plaintext.write(self.blocks(&filled[..block], buffer))?;
        }
        let (whole, rest) = ciphertext.split_at(ciphertext.len() / block * block);
        for piece in whole.chunks(PIECE) {
            plaintext.write(self.blocks(piece, buffer))?;
        }
        self.pending[..rest.len()].copy_from_slice(rest);
        self.used = rest.len();
        Ok(())
    }
}

/// XML Encryption 1.1 section 5.2: the initialization vector, then the blocks.
/// The last octet of the padding is its length, the others are arbitrary
/// (section 5.2.1), and none of them authenticates anything.
/// <https://www.w3.org/TR/xmlenc-core1/#sec-Alg-Block>
pub(super) fn cbc<C: BlockCipherDecrypt + KeyInit>(
    key: &[u8],
    ciphertext: &mut dyn StoredCiphertext,
    plaintext: &mut dyn PlaintextWorkspace,
) -> Result<(), ProviderError> {
    let block = C::block_size();
    let length = ciphertext.length();
    if length < 2 * block as u64 || !length.is_multiple_of(block as u64) {
        return Err(ProviderError::InvalidInput(
            ProviderInputError::AesCbcFraming,
        ));
    }
    let mut buffer = Zeroizing::new([0; PIECE]);
    let (mut state, last) = read(
        ciphertext,
        block,
        block,
        |vector| Cbc::<C>::begin(key, vector),
        |state, piece| state.update(piece, &mut buffer, plaintext),
    )?;
    let last = state.blocks(&last[..block], &mut buffer[..]);
    let padding = usize::from(last[block - 1]);
    if !(1..=block).contains(&padding) {
        return Err(ProviderError::InvalidInput(
            ProviderInputError::AesCbcCiphertext,
        ));
    }
    plaintext.write(&last[..block - padding])
}

#[cfg(all(test, feature = "std"))]
mod tests;
