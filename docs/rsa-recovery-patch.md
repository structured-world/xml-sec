# Fixed-Width RSA Recovery

`src/provider/rsa_pkcs1v15.rs` recovers an XML Encryption content key from an
RSAES-PKCS1-v1_5 `EncryptedKey` through the shared
`structured_pkix::rsa::decrypt_pkcs1v15_implicit`. That primitive owns the fixed-length
decryption with implicit rejection: range normalization of the ciphertext, the substitute and
the constant-time selection, with no validity output. This crate keeps the XML Encryption
content-key widths (128, 192 and 256 bits) and supplies the RustCrypto
[`rsa`](https://github.com/RustCrypto/RSA) key as the backend of the private operation:
RSA arithmetic, blinding and fault checking stay in its `hazmat::rsa_decrypt_and_check`
primitive. No second RSA engine is introduced, and the FIPS and PKCS#11 providers do not fall
back to it.

The recovery returns a fixed-width key: the transported key, or for a rejected padding its
substitute. The padding validity selects those octets and goes no further: no operation,
decryption included, consults it afterwards, so every outcome is decided by the work done with
the key. A decryption that consulted it after its content work would succeed for content
encrypted under the key only when the padding held, and tell anyone able to request both
operations which paddings the private key accepts.

The substitute is deterministic, as
[draft-irtf-cfrg-rsa-guidance-10 §7.2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-rsa-guidance-10#section-7.2)
specifies and OpenSSL 3.2 implements: KDK = HMAC-SHA256(SHA256(I2OSP(d, k)), C) and the
alternative message AM = IRPRF(KDK, "message", k). The draft selects the returned length with
the PRF for a decryption API that returns any message length; here the content-key width is
public (the usage-specific API of its §8) and takes that length's place, so the substitute is
the last CEK-width octets of AM. One ciphertext always yields one key, accepted or rejected, so
a signature, an encryption or a key wrap made with a recovered key shows nothing of the padding
on replay (§7.3). The draft's appendix B.1 vectors and an independent derivation in the tests
check the result.

[RFC 8017 §7.2.2](https://www.rfc-editor.org/rfc/rfc8017#section-7.2.2) defines the encoding
checks; the known CEK width makes the delimiter position public. Every width-correct
ciphertext, including representatives at least as large as the modulus, performs blinded RSA
and yields the substitute when rejected. Operational RNG, arithmetic and resource failures
still fail closed. The recovery's work is charged to the execution the caller hands the
provider; an XML Encryption operation keeps no account of its own, so it hands a ceiling-free
one and its policy bounds the number of recoveries.

Implicit rejection does not make CBC authenticated: content decrypted under a substitute may
pass CBC padding and return unauthenticated bytes, as under any wrong key.
[XMLEnc 1.1 §6.1.2](https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-bleichenbacher-attack)
warns that fallback keys do not defeat CBC-based chosen-ciphertext attacks. Prefer RSA-OAEP
with authenticated content; CBC content requires external authentication.
