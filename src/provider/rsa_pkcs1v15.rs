//! Fixed-width session-key adaptation of `rsa` PKCS#1 v1.5 recovery.
//!
//! Source: `RustCrypto` `rsa`, src/pkcs1v15.rs and
//! `src/algorithms/pkcs1v15.rs` (MIT OR Apache-2.0), first adapted from the
//! sadco-io/sad-rsa 0.10.2 fork of it.
//! RSA arithmetic, blinding and fault checking remain in that dependency.
//! Unlike its general-message API, this adapter never exposes padding
//! validity or a variable-length result: a rejected padding yields the
//! deterministic implicit-rejection substitute of
//! draft-irtf-cfrg-rsa-guidance-10 section 7.2.
//! The generic fixed-length decryption with implicit rejection moves to the
//! shared `structured-pkix` crate (signature-primitives#405); this module
//! keeps the XML Encryption content-key widths and the provider integration.

use crypto_bigint::{BoxedUint, CtAssign, CtLt};
use hmac::{Hmac, KeyInit as _, Mac as _};
use rsa::{
    PrivateKey as RsaPrivateKey,
    traits::{PrivateKeyParts as _, PublicKeyParts},
};
use sha2::{Digest as _, Sha256};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use super::{CryptoProvider, ProviderError, ProviderInputError, ProviderRng, RecoveredContentKey};

/// The implicit rejection pseudo-random function (IRPRF) of
/// draft-irtf-cfrg-rsa-guidance-10 section 7.1: the left-most octets of
/// HMAC-SHA256(KDK, I || label || bitLength) for I = 0, 1, ...
/// <https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-rsa-guidance-10#section-7.1>
fn irprf(kdk: &[u8], label: &[u8], output: &mut [u8]) -> Result<(), ProviderError> {
    // The output is an RSA modulus width, which the key import bounds far
    // below the 8192 octets the function allows.
    let bit_length = output
        .len()
        .checked_mul(8)
        .and_then(|bits| u16::try_from(bits).ok())
        .ok_or(ProviderError::InvalidInput(
            ProviderInputError::PrimitiveInitialization("RSA modulus width"),
        ))?;
    let keyed = Hmac::<Sha256>::new_from_slice(kdk).expect("HMAC accepts a 32-octet key");
    for (iteration, chunk) in output.chunks_mut(32).enumerate() {
        // At most 8192 / 32 iterations, so the iterator fits two octets.
        let iterator = u16::try_from(iteration).expect("bounded by the output width");
        let mut mac = keyed.clone();
        mac.update(&iterator.to_be_bytes());
        mac.update(label);
        mac.update(&bit_length.to_be_bytes());
        let block = Zeroizing::new(mac.finalize().into_bytes());
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    Ok(())
}

/// The substitute a rejected padding yields: the last `key_len` octets of the
/// alternative message AM of draft-irtf-cfrg-rsa-guidance-10 section 7.2
/// step 3, `IRPRF(HMAC-SHA256(SHA256(I2OSP(d, k)), C), "message", k)`. The
/// draft picks the returned length AL with the PRF for an API that returns
/// any message length; this API recovers a content key whose width is public
/// (the usage-specific API of section 8), which takes AL's place. The same
/// ciphertext always yields the same substitute, so a replay cannot tell a
/// rejected padding from an accepted one (section 7.3).
/// <https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-rsa-guidance-10#section-7.2>
fn implicit_rejection_substitute(
    key: &RsaPrivateKey,
    ciphertext: &[u8],
    key_len: usize,
) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let width = key.size();
    // D = I2OSP(d, k), from d as stored rather than recomputed from the CRT
    // parameters (section 7.2 step 3.1.a). d < n, so its significant octets
    // fit k; the representation's leading octets beyond k are zero.
    let exponent = Zeroizing::new(key.d().to_be_bytes());
    let mut d = Zeroizing::new(vec![0_u8; width]);
    let copied = exponent.len().min(width);
    d[width - copied..].copy_from_slice(&exponent[exponent.len() - copied..]);
    let d_hash = Zeroizing::new(Sha256::digest(d.as_slice()));
    // The ciphertext is exactly k octets here, so it needs no left padding.
    let mut mac = Hmac::<Sha256>::new_from_slice(&d_hash).expect("HMAC accepts any key length");
    mac.update(ciphertext);
    let kdk = Zeroizing::new(mac.finalize().into_bytes());
    let mut message = Zeroizing::new(vec![0_u8; width]);
    irprf(&kdk, b"message", &mut message)?;
    Ok(Zeroizing::new(message[width - key_len..].to_vec()))
}

pub(super) fn recover(
    provider: &dyn CryptoProvider,
    key: &RsaPrivateKey,
    ciphertext: &[u8],
    key_len: usize,
) -> Result<RecoveredContentKey, ProviderError> {
    let width = key.size();
    if !matches!(key_len, 16 | 24 | 32) || width < key_len + 11 {
        return Err(ProviderError::InvalidInput(
            ProviderInputError::PrimitiveInitialization("XMLEnc content-key width"),
        ));
    }
    if ciphertext.len() != width {
        return Err(ProviderError::InvalidInput(
            ProviderInputError::PrimitiveInitialization("RSA ciphertext width"),
        ));
    }
    // Derived before the padding is examined and whatever it holds, so the
    // work done does not depend on its validity.
    let mut output = implicit_rejection_substitute(key, ciphertext, key_len)?;
    let mut representative = BoxedUint::from_be_slice(ciphertext, key.n_bits_precision())
        .map_err(|error| super::rustcrypto::map_rsa_error(&error.into()))?;
    let in_range = representative.ct_lt(key.n());
    // Normalize an out-of-range public representative, but retain its invalidity.
    // Every width-correct input still performs blinded RSA and content work.
    representative.ct_assign(
        &BoxedUint::zero_with_precision(key.n_bits_precision()),
        !in_range,
    );
    let decoded = Zeroizing::new(
        rsa::hazmat::rsa_decrypt_and_check(key, Some(&mut ProviderRng(provider)), &representative)
            .map_err(|error| super::rustcrypto::map_rsa_error(&error))?,
    );
    let encoded = Zeroizing::new(decoded.to_be_bytes());
    let encoded = &encoded[encoded.len() - width..];
    // RFC 8017 §7.2.2 Step 3: 00 || 02 || at least eight nonzero PS bytes
    // || 00 || M. Expected CEK width makes the delimiter position public,
    // avoiding the donor's variable-length alignment/materialization entirely.
    // https://www.rfc-editor.org/rfc/rfc8017#section-7.2.2
    let delimiter = width - key_len - 1;
    let mut valid = encoded[0].ct_eq(&0)
        & encoded[1].ct_eq(&2)
        & encoded[delimiter].ct_eq(&0)
        & Choice::from(in_range.to_u8());
    for byte in &encoded[2..delimiter] {
        valid &= !byte.ct_eq(&0);
    }
    for (output, recovered) in output.iter_mut().zip(&encoded[delimiter + 1..]) {
        *output = u8::conditional_select(output, recovered, valid);
    }
    // The validity selected the octets and goes no further: nothing after the
    // recovery can tell the recovered key from the substitute.
    Ok(RecoveredContentKey::confirmed(core::mem::take(
        &mut *output,
    )))
}

#[cfg(test)]
mod tests;
