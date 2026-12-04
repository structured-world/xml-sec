//! XML Encryption content-key recovery over the shared RSAES-PKCS1-v1_5
//! implicit rejection of `structured-pkix`.
//!
//! The shared primitive owns the fixed-length decryption with implicit
//! rejection of draft-irtf-cfrg-rsa-guidance-10 section 7: range
//! normalization, the IRPRF substitute and the constant-time selection, with
//! no validity output. This module keeps the XML Encryption content-key
//! widths and supplies the `RustCrypto` key as the backend of its blinded,
//! fault-checked private operation.

use crypto_bigint::BoxedUint;
use rsa::{
    PrivateKey as RsaPrivateKey,
    traits::{PrivateKeyParts as _, PublicKeyParts},
};
use structured_asn1::memory::{Memory, MemoryError, Work};
use structured_pkix::rsa::{ImplicitRejectionError, ImplicitRejectionKey};
use zeroize::Zeroizing;

use super::{CryptoProvider, ProviderError, ProviderInputError, ProviderRng, RecoveredContentKey};

/// A `RustCrypto` RSA private key as the implicit-rejection backend, drawing
/// its blinding from the selected provider.
struct Backend<'k> {
    key: &'k RsaPrivateKey,
    provider: &'k dyn CryptoProvider,
}

/// `value` as I2OSP(value, `output.len()`): its trailing octets, left-padded
/// with zeros. The representation width follows the modulus precision, never
/// the value, so the copy does not depend on a secret value's length.
fn write_fixed(value: &BoxedUint, output: &mut [u8]) {
    let encoded = Zeroizing::new(value.to_be_bytes());
    let width = output.len();
    let copied = encoded.len().min(width);
    output[..width - copied].fill(0);
    output[width - copied..].copy_from_slice(&encoded[encoded.len() - copied..]);
}

impl ImplicitRejectionKey for Backend<'_> {
    type Error = ProviderError;

    fn modulus_len(&self) -> usize {
        self.key.size()
    }

    fn write_modulus(&self, output: &mut [u8]) -> Result<(), Self::Error> {
        write_fixed(self.key.n(), output);
        Ok(())
    }

    fn write_private_exponent(&self, output: &mut [u8]) -> Result<(), Self::Error> {
        // d as stored, not recomputed from the CRT parameters
        // (draft-irtf-cfrg-rsa-guidance-10 section 7.2 step 3.1.a); d < n, so
        // its significant octets fit the modulus width.
        write_fixed(self.key.d(), output);
        Ok(())
    }

    fn decrypt_in_place<W: Work>(
        &self,
        representative: &mut [u8],
        work: &W,
    ) -> Result<(), Self::Error> {
        // An estimate admitted before it runs, not an upper bound: one
        // multiplication of the modulus limbs (of the target's width) per
        // modulus bit, the order of one full-width exponentiation. A CRT key
        // costs less; a multiprime key or one without CRT parameters takes
        // the full-width path, with blinding and the fault check on top. The
        // backend's own big-integer storage is not routed through the account.
        let limbs = self
            .key
            .n_bits_precision()
            .div_ceil(crypto_bigint::Limb::BITS);
        let units = u64::from(limbs)
            .checked_mul(u64::from(limbs))
            .and_then(|square| square.checked_mul(u64::from(self.key.n_bits_precision())))
            .ok_or(ProviderError::Resource(MemoryError::WorkExceeded))?;
        work.charge_work(units).map_err(ProviderError::Resource)?;
        let ciphertext = BoxedUint::from_be_slice(representative, self.key.n_bits_precision())
            .map_err(|error| super::rustcrypto::map_rsa_error(&error.into()))?;
        let decoded = Zeroizing::new(
            rsa::hazmat::rsa_decrypt_and_check(
                self.key,
                Some(&mut ProviderRng(self.provider)),
                &ciphertext,
            )
            .map_err(|error| super::rustcrypto::map_rsa_error(&error))?,
        );
        write_fixed(&decoded, representative);
        Ok(())
    }
}

/// Recovers a content key of the public width `key_len` from `ciphertext`
/// under `key`: the transported key, or the deterministic substitute of that
/// width when the encoding is rejected, with nothing telling them apart.
/// `memory` is the execution the recovery runs in.
pub(super) fn recover(
    provider: &dyn CryptoProvider,
    key: &RsaPrivateKey,
    ciphertext: &[u8],
    key_len: usize,
    memory: &Memory,
) -> Result<RecoveredContentKey, ProviderError> {
    // XMLEnc content keys are 128, 192 or 256 bits wide.
    if !matches!(key_len, 16 | 24 | 32) {
        return Err(ProviderError::InvalidInput(
            ProviderInputError::PrimitiveInitialization("XMLEnc content-key width"),
        ));
    }
    let mut output = Zeroizing::new(vec![0_u8; key_len]);
    structured_pkix::rsa::decrypt_pkcs1v15_implicit(
        &Backend { key, provider },
        ciphertext,
        &mut output,
        memory,
    )
    .map_err(|error| match error {
        ImplicitRejectionError::CiphertextWidth => ProviderError::InvalidInput(
            ProviderInputError::PrimitiveInitialization("RSA ciphertext width"),
        ),
        ImplicitRejectionError::MessageWidth => ProviderError::InvalidInput(
            ProviderInputError::PrimitiveInitialization("XMLEnc content-key width"),
        ),
        ImplicitRejectionError::Resource(cause) => ProviderError::Resource(cause),
        ImplicitRejectionError::Backend(cause) => cause,
        // The modulus width or value the key reported is outside the shared
        // primitive's range: a key this backend cannot recover with.
        _ => {
            ProviderError::InvalidInput(ProviderInputError::PrimitiveInitialization("RSA modulus"))
        }
    })?;
    // The validity selected the octets inside the shared primitive and goes
    // no further: nothing after the recovery can tell the recovered key from
    // the substitute.
    Ok(RecoveredContentKey::confirmed(core::mem::take(
        &mut *output,
    )))
}

#[cfg(test)]
mod tests;
