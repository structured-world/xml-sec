//! A provider whose encryption state returns wrong lengths.

use structured_asn1::memory::Memory;
use xml_sec::provider::{
    CryptoProvider, DigestState, EncryptionState, KdfParameters, MAX_ENCRYPTION_OVERHEAD,
    ProviderCapability, ProviderError, default_provider,
};
use xml_sec::xmldsig::{
    DigestAlgorithm, DsigError, SignatureAlgorithm, SigningKey, SigningKeyError, VerifyingKey,
};
use xml_sec::xmlenc::{
    ChaChaParametersRef, DataEncryptionAlgorithm, KeyWrapAlgorithm, RsaOaepParameters,
};

/// What the state gets wrong.
#[derive(Clone, Copy)]
pub enum Miscount {
    /// A piece is longer than its buffer.
    Piece,
    /// The end is longer than its buffer.
    End,
    /// The end is left out.
    NoEnd,
}

pub struct MiscountingEncryption(pub Miscount);

struct State<'p> {
    state: Box<dyn EncryptionState + 'p>,
    miscount: Miscount,
}

impl EncryptionState for State<'_> {
    fn update(&mut self, plaintext: &[u8], ciphertext: &mut [u8]) -> Result<usize, ProviderError> {
        let written = self.state.update(plaintext, ciphertext)?;
        Ok(match self.miscount {
            Miscount::Piece => ciphertext.len() + 1,
            Miscount::End | Miscount::NoEnd => written,
        })
    }
    fn finalize(
        &mut self,
        ciphertext: &mut [u8; MAX_ENCRYPTION_OVERHEAD],
    ) -> Result<usize, ProviderError> {
        let written = self.state.finalize(ciphertext)?;
        Ok(match self.miscount {
            Miscount::Piece => written,
            Miscount::End => ciphertext.len() + 1,
            Miscount::NoEnd => 0,
        })
    }
}

impl CryptoProvider for MiscountingEncryption {
    fn name(&self) -> &'static str {
        "miscounting-encryption"
    }
    fn supports(&self, capability: ProviderCapability<'_>) -> bool {
        default_provider().supports(capability)
    }
    fn fill_random(&self, output: &mut [u8]) -> Result<(), ProviderError> {
        default_provider().fill_random(output)
    }
    fn derive_key(
        &self,
        parameters: &KdfParameters<'_>,
        secret: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        default_provider().derive_key(parameters, secret)
    }
    fn begin_digest(
        &self,
        algorithm: DigestAlgorithm,
        memory: &Memory,
    ) -> Result<Box<dyn DigestState + '_>, ProviderError> {
        default_provider().begin_digest(algorithm, memory)
    }
    fn sign(
        &self,
        key: &dyn SigningKey,
        algorithm: SignatureAlgorithm,
        data: &[u8],
    ) -> Result<Vec<u8>, SigningKeyError> {
        default_provider().sign(key, algorithm, data)
    }
    fn verify(
        &self,
        key: &dyn VerifyingKey,
        algorithm: SignatureAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, DsigError> {
        default_provider().verify(key, algorithm, data, signature)
    }
    fn encrypt_data(
        &self,
        algorithm: DataEncryptionAlgorithm,
        key: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        default_provider().encrypt_data(algorithm, key, plaintext)
    }
    fn begin_encryption(
        &self,
        algorithm: DataEncryptionAlgorithm,
        key: &[u8],
        parameters: Option<ChaChaParametersRef<'_>>,
        memory: &Memory,
    ) -> Result<Box<dyn EncryptionState + '_>, ProviderError> {
        Ok(Box::new(State {
            state: default_provider().begin_encryption(algorithm, key, parameters, memory)?,
            miscount: self.0,
        }))
    }
    fn decrypt_data(
        &self,
        algorithm: DataEncryptionAlgorithm,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        default_provider().decrypt_data(algorithm, key, ciphertext)
    }
    fn wrap_key(
        &self,
        algorithm: KeyWrapAlgorithm,
        kek: &[u8],
        key: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        default_provider().wrap_key(algorithm, kek, key)
    }
    fn unwrap_key(
        &self,
        algorithm: KeyWrapAlgorithm,
        kek: &[u8],
        wrapped: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        default_provider().unwrap_key(algorithm, kek, wrapped)
    }
    fn transport_key(
        &self,
        key: &dyn xml_sec::provider::KeyTransportKey,
        parameters: &RsaOaepParameters,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        default_provider().transport_key(key, parameters, plaintext)
    }
    fn recover_key(
        &self,
        key: &dyn xml_sec::provider::KeyRecoveryKey,
        parameters: &RsaOaepParameters,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ProviderError> {
        default_provider().recover_key(key, parameters, ciphertext)
    }
}
