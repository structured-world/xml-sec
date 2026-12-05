use super::*;
use crate::rsa_encoding::RsaPrivateKeyEncoding as _;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};

/// The substitute draft-irtf-cfrg-rsa-guidance-10 section 7.2 step 3 derives
/// for `ciphertext`, computed independently of the shared primitive: the last
/// `key_len` octets of `IRPRF(HMAC-SHA256(SHA256(I2OSP(d, k)), C), "message", k)`
/// with the IRPRF of section 7.1.
/// <https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-rsa-guidance-10#section-7.2>
fn substitute(key: &RsaPrivateKey, ciphertext: &[u8], key_len: usize) -> Vec<u8> {
    let width = key.size();
    let mut d = vec![0_u8; width];
    write_fixed(key.d(), &mut d);
    let mut mac = Hmac::<Sha256>::new_from_slice(&Sha256::digest(&d)).expect("any key length");
    mac.update(ciphertext);
    let kdk = mac.finalize().into_bytes();
    let bit_length = u16::try_from(width * 8).expect("a test modulus");
    let mut message = Vec::with_capacity(width);
    for iteration in 0..width.div_ceil(32) {
        let mut block = Hmac::<Sha256>::new_from_slice(&kdk).expect("a 32-octet key");
        block.update(&u16::try_from(iteration).expect("few blocks").to_be_bytes());
        block.update(b"message");
        block.update(&bit_length.to_be_bytes());
        message.extend_from_slice(&block.finalize().into_bytes());
    }
    message.truncate(width);
    message[width - key_len..].to_vec()
}

/// An execution without ceilings, as an operation without an account runs.
fn memory() -> Memory {
    Memory::new(std::sync::Arc::new(
        structured_asn1::memory::MemoryAccount::new(usize::MAX, usize::MAX),
    ))
}

fn recover(
    provider: &dyn CryptoProvider,
    key: &RsaPrivateKey,
    ciphertext: &[u8],
    key_len: usize,
) -> Result<RecoveredContentKey, ProviderError> {
    super::recover(provider, key, ciphertext, key_len, &memory())
}

fn private_key() -> RsaPrivateKey {
    RsaPrivateKey::from_pkcs8_pem(include_str!(
        "../../../tests/fixtures/keys/rsa/rsa-2048-key.pem"
    ))
    .expect("valid RSA fixture")
}

fn encrypt_encoded(key: &RsaPrivateKey, encoded: &[u8]) -> Vec<u8> {
    let value =
        BoxedUint::from_be_slice(encoded, key.n_bits_precision()).expect("modulus-width block");
    let ciphertext = rsa::hazmat::rsa_encrypt(&key.to_public_key(), &value)
        .expect("encoded representative below modulus")
        .to_be_bytes();
    ciphertext[ciphertext.len() - key.size()..].to_vec()
}

#[test]
fn fixed_width_recovery_checks_every_padding_boundary() {
    // A fixed delimiter must enforce the complete RFC 8017 encoding, not
    // merely return the expected number of bytes after implicit rejection.
    let key = private_key();
    let provider = super::super::RustCryptoProvider;
    for key_len in [16, 24, 32] {
        let delimiter = key.size() - key_len - 1;
        let mut encoded = vec![0x31; key.size()];
        encoded[0] = 0;
        encoded[1] = 2;
        encoded[delimiter] = 0;
        let candidate = recover(&provider, &key, &encrypt_encoded(&key, &encoded), key_len)
            .expect("valid recovery");
        assert_eq!(candidate.bytes(), &encoded[delimiter + 1..]);
        for (position, replacement) in [(0, 1), (1, 1), (2, 0), (delimiter - 1, 0), (delimiter, 1)]
        {
            let previous = encoded[position];
            encoded[position] = replacement;
            let ciphertext = encrypt_encoded(&key, &encoded);
            let candidate =
                recover(&provider, &key, &ciphertext, key_len).expect("fixed-width candidate");
            // The rejected encoding yields exactly its substitute.
            assert_eq!(
                candidate.bytes(),
                substitute(&key, &ciphertext, key_len).as_slice(),
                "position {position}"
            );
            assert_ne!(
                candidate.bytes(),
                &encoded[delimiter + 1..],
                "position {position}"
            );
            encoded[position] = previous;
        }
    }
}

#[test]
fn an_out_of_range_representative_yields_its_substitute() {
    // A width-correct representative >= n is rejected implicitly like a bad
    // padding: its substitute, never an error.
    let key = private_key();
    let bytes = key.n().to_be_bytes();
    let bytes = &bytes[bytes.len() - key.size()..];
    let candidate = recover(&super::super::RustCryptoProvider, &key, bytes, 16)
        .expect("normalized invalid candidate");
    assert_eq!(candidate.bytes(), substitute(&key, bytes, 16).as_slice());
    assert!(recover(&super::super::RustCryptoProvider, &key, &bytes[1..], 16).is_err());
    assert!(recover(&super::super::RustCryptoProvider, &key, bytes, 15).is_err());
}

/// The 2048-bit key of draft-irtf-cfrg-rsa-guidance-10 appendix B.1.1.
/// <https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-rsa-guidance-10#appendix-B.1.1>
const GUIDANCE_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDIzIOXFAmNpWyq
I2QPk9yJl8FjcpaPwbDG31ETwclOiyHkitIpfmVBkBG05tj15zsbeLJXQAMh0e9r
YC1OyM6NFByUkF60rTBmOaSSBlNLbn8mB0I+l9/9EzyI1yE5ne+8fpbM3L1/Oq4f
6JJxK/tJKYF9URZmRAofrLeiCPXqFlkQrdij8tSXICNgzLYyAk8NBxacGRjzFveU
sUOu9U7IdSKkwCl4+WiZgL/79knDB+gYGb/4hAljjUi9lL4VK1n/ZJ+gvWKdD/oY
E8Or9LVr08LqVGXf+hRYkpKp2KJK0mvn7gUQdBtjgtQ8g9W/pApGYT0GK+RFUX28
rwy04adpAgMBAAECggEAFFUBDg8tWHZjpmam/xzNu/Dt2BAGRtAqAjkikImSxK05
5VZZKXJu9lCMOnEVjvC2/3UdOdB1gLstLwYyEEQtBgP/UNu9ezX+LJuxmkehr4Wk
wkkB4CyotYt5GbIO3zKqz79RrbS8S2G5t+loyqTVcPcO8Y2AYyKIk+R9Q578p5Ml
m88s0Qij2GiM3weOeseZlp8jOdLB9SK5aWhGKakzuq7CaBYl6rhPTlb0RH6diPua
GZz3ECPg4lexREGzPITTvGfKgDHSYSYYEDp6CkCEQmL3XYiQzWFuUfkDVIj9bgmd
6P9tZaT/EYJUgHyfWNL7uouhUdyMaL40nJd6IE4EwQKBgQD49a1rqCiTG+pFm4o/
bcBB0jSCQJwlcelj8x90hgKiVjcbOIPtRZ7PlwUmRZ7dFuBVIvWkXZR1Gy7C2vJy
x/iBalLADRgIAXFjTaiZ15cyIvUbk3YwVIaWqffYwkpZSXwe/NRVz7l+6G0rbTSX
KzMv2jA/BJmbTra1zAuzPndh3QKBgQDOei47SakLljMKEtxoK9+9+66N1twDthR6
771XV0Pw9tpNhiNQYbca/ZytLTQCXlashrD3dD6zXhrLyiN4lUJEZbcG7SIXXlcY
yMcLZwPqj2tRD5Rb5I5aNrs8PJFzK1id/AXXLYCQMZRFK9ohNIZH7HKUPxGoRuYv
rr6OtTaw/QKBgHb+FfGK4jnN8d9rRFykvGu5aNeIwhkzpPXc0oADPWcSBizAim3y
BMH70L5GMHRD5t1KZFY3VCnU4DjKJW+vHJvekcaxe3b4GZX5HEjLvrx78ONJTAg1
nk6M1qWH17ltYiH9fg+1xVdfCC7ld2l5gHGyu7SjIjgVG0cxS7ZUeQMRAoGBAJmI
SLBVSZoQCcvH0pSzax/98gIObnNkBT6U3hoADck0BYf34nJ29ozfYI11O2M3ewO2
9AhNLAJ8SziWCmIzup7Zc4t28Q6nW+RWB4v3AfZ8xrPz/cGG5kM2x2s3LoCRDsgL
CtzCPQL7muEEhqKCSAdbTqflbd/POILkUVYUcaKRAoGAZDv3RkKffYNmegZTAhNH
77/AXmNR+CGp3rtg4OzN5QBa2ensMeVY9+ksKTKOdFadfO98dMq8KzVe1AGhoJFL
Tjy7BkhOWBlgURae0UyqLvpuoETgVNJhRMwWKcVQEFWKBOEz9Et8JE2sJb+RPFe4
kO5J9UglnNY0BP72hZ3Pl1o=
-----END PRIVATE KEY-----
";

/// Appendix B.1.6, "Invalid decrypting to max size": the ciphertext and the
/// 245-octet message implicit rejection returns for it, the last octets of
/// the alternative message AM.
const GUIDANCE_MAX_CIPHERTEXT: &str = concat!(
    "48cceab10f39a4db32f60074feea473cbcdb7accf92e150417f76b44756b190e",
    "843e79ec12aa85083a21f5437e7bad0a60482e601198f9d86923239c8786ee72",
    "8285afd0937f7dde12717f28389843d7375912b07b991f4fdb0190fced8ba665",
    "314367e8c5f9d2981d0f5128feeb46cb50fc237e64438a86df198dd0209364ae",
    "3a842d77532b66b7ef263b83b1541ed671b120dfd660462e2107a4ee7b964e73",
    "4a7bd68d90dda61770658a3c242948532da32648687e0318286473f675b412d6",
    "468f013f14d760a358dfcad3cda2afeec5e268a37d250c37f722f468a70dfd92",
    "d7294c3c1ee1e7f8843b7d16f9f37ef35748c3ae93aa155cdcdfeb4e78567303",
);
const GUIDANCE_MAX_MESSAGE: &str = concat!(
    "22d850137b9eebe092b24f602dc5bb7918c16bd89ddbf20467b119d205f9c2e4",
    "bd7d2592cf1e532106e0f33557565923c73a02d4f09c0c22bea89148183e6031",
    "7f7028b3aa1f261f91c979393101d7e15f4067e63979b32751658ef769610fe9",
    "7cf9cef3278b3117d384051c3b1d82c251c2305418c8f6840530e631aad63e70",
    "e20e025bcd8efb54c92ec6d3b106a2f8e64eeff7d38495b0fc50c97138af4b1c",
    "0a67a1c4e27b077b8439332edfa8608dfeae653cd6a628ac550395f7e74390e4",
    "2c11682234870925eeaa1fa71b76cf1f2ee3bda69f6717033ff8b7c95c9799e7",
    "a3bea5e7e4a1c359772fb6b1c6e6c516661dfe30c3",
);
/// Appendix B.1.13, "Invalid with padding separator missing".
const GUIDANCE_NO_SEPARATOR_CIPHERTEXT: &str = concat!(
    "3d1b97e7aa34eaf1f4fc171ceb11dcfffd9a46a5b6961205b10b302818c1fcc9",
    "f4ec78bf18ea0cee7e9fa5b16fb4c611463b368b3312ac11cf9c06b7cf72b54e",
    "284848a508d3f02328c62c2999d0fb60929f81783c7a256891bc2ff4d91df2af",
    "96a24fc5701a1823af939ce6dbdc510608e3d41eec172ad2d51b9fc61b4217c9",
    "23cadcf5bac321355ef8be5e5f090cdc2bd0c697d9058247db3ad613fdce87d2",
    "955a6d1c948a5160f93da21f731d74137f5d1f53a1923adb513d2e6e1589d44c",
    "c079f4c6ddd471d38ac82d20d8b1d21f8d65f3b6907086809f4123e08d86fb38",
    "729585de026a485d8f0e703fd4772f6668febf67df947b82195fa3867e3a3065",
);

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
        .collect()
}

#[test]
fn a_rejected_recovery_yields_the_guidance_alternative_message() {
    // Implicit rejection derives its substitute from the private key and the
    // ciphertext as draft-irtf-cfrg-rsa-guidance-10 section 7.2 step 3 does;
    // the content-key width replaces the generated length AL, so the
    // substitute is the last `key_len` octets of the alternative message AM,
    // which the published vector ends with. A random substitute would let
    // replays tell a rejected padding from an accepted one (section 7.3).
    let key = RsaPrivateKey::from_pkcs8_pem(GUIDANCE_KEY).expect("guidance key");
    let provider = super::super::RustCryptoProvider;
    let ciphertext = hex(GUIDANCE_MAX_CIPHERTEXT);
    let message = hex(GUIDANCE_MAX_MESSAGE);
    for key_len in [16, 24, 32] {
        let candidate = recover(&provider, &key, &ciphertext, key_len).expect("a candidate");
        assert_eq!(
            candidate.bytes(),
            &message[message.len() - key_len..],
            "{key_len}"
        );
        // Every recovery of one ciphertext yields the same substitute.
        let again = recover(&provider, &key, &ciphertext, key_len).expect("a candidate");
        assert_eq!(again.bytes(), candidate.bytes());
    }
    // Another ciphertext under the same key yields an independent substitute.
    let other =
        recover(&provider, &key, &hex(GUIDANCE_NO_SEPARATOR_CIPHERTEXT), 32).expect("a candidate");
    assert_ne!(other.bytes(), &message[message.len() - 32..]);
}

#[test]
fn a_recovery_is_admitted_in_its_execution_before_it_runs() {
    // The recovery charges its work to the execution it runs in: an account
    // with no work left refuses it as a resource refusal, before any private
    // operation, never as a finding about the ciphertext.
    let key = private_key();
    let spent = Memory::new(std::sync::Arc::new(
        structured_asn1::memory::MemoryAccount::new(usize::MAX, 0),
    ));
    let ciphertext = vec![1_u8; key.size()];
    let refused = super::recover(
        &super::super::RustCryptoProvider,
        &key,
        &ciphertext,
        16,
        &spent,
    );
    assert!(
        matches!(refused, Err(ProviderError::Resource(_))),
        "{refused:?}"
    );
}

#[test]
fn an_exported_key_looks_alike_whatever_the_padding() {
    // A key leaving the recovery must look the same whether the padding
    // held: the recovered key, or the substitute of its width, never an
    // error that would be a padding oracle.
    let key = private_key();
    let provider = super::super::RustCryptoProvider;
    let delimiter = key.size() - 16 - 1;
    let mut encoded = vec![0x31; key.size()];
    encoded[0] = 0;
    encoded[1] = 2;
    encoded[delimiter] = 0;
    let valid = recover(&provider, &key, &encrypt_encoded(&key, &encoded), 16)
        .expect("valid recovery")
        .into_key()
        .expect("a recovered key");
    assert_eq!(valid.as_slice(), &encoded[delimiter + 1..]);
    encoded[1] = 1;
    let rejected = recover(&provider, &key, &encrypt_encoded(&key, &encoded), 16)
        .expect("fixed-width invalid candidate")
        .into_key()
        .expect("a substitute, not an error");
    assert_eq!(rejected.len(), 16);
    assert_ne!(rejected.as_slice(), &encoded[delimiter + 1..]);
}
