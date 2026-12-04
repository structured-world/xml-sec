# Fixed-Width RSA Recovery Adaptation

`src/provider/rsa_pkcs1v15.rs` adapts the PKCS#1 v1.5 padding recovery of
the RustCrypto [`rsa`](https://github.com/RustCrypto/RSA) crate, specifically
`src/pkcs1v15.rs::decrypt` and its `src/algorithms/pkcs1v15.rs` padding check.
The existing dependency remains responsible for RSA arithmetic, blinding and fault checking
through its `hazmat::rsa_decrypt_and_check` primitive. No second RSA engine is introduced.

The general-message donor API returns a message of any length. The local adaptation returns
a fixed-width key instead: the recovered key, or for a rejected padding its substitute, chosen
in constant time. The padding validity selects those octets and goes no further: no operation,
decryption included, consults it afterwards, so every outcome is decided by the work done with
the key. A decryption that consulted it after its content work would succeed for content
encrypted under the key only when the padding held, and tell anyone able to request both
operations which paddings the private key accepts.

The fallback is deterministic, as
[draft-irtf-cfrg-rsa-guidance-10 §7.2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-rsa-guidance-10#section-7.2)
specifies and OpenSSL 3.2 implements: KDK = HMAC-SHA256(SHA256(I2OSP(d, k)), C) and the
alternative message AM = IRPRF(KDK, "message", k). The draft selects the returned length with
the PRF for a decryption API that returns any message length; here the content-key width is
public (the usage-specific API of its §8) and takes that length's place, so the substitute is
the last CEK-width octets of AM. It is derived before the padding is examined, whatever the
padding holds. One ciphertext always yields one key, accepted or rejected, so a signature, an
encryption or a key wrap made with a recovered key shows nothing of the padding on replay
(§7.3). The draft's appendix B.1 vectors check the derivation.

[RFC 8017 §7.2.2](https://www.rfc-editor.org/rfc/rfc8017#section-7.2.2) defines the encoding
checks. Since the CEK length is known from the content algorithm, its delimiter position is
public. A single linear padding scan replaces the donor's variable-length alignment buffers.
All width-correct ciphertexts, including representatives at least as large as the modulus,
perform blinded RSA; out-of-range values are normalized before the private operation,
which itself refuses representatives not below the modulus, and yield the substitute. Operational
RNG or arithmetic failures still fail closed. Secret decoded integers, encoded blocks and
candidate bytes are zeroized on drop.

This is a narrow embedded adaptation, not a whole dependency fork or a separately published
crate. It remains in the single `xml-sec` package. Updating `rsa` requires checking the
named donor functions and its arithmetic API against this adaptation. Regression tests cover
all supported CEK lengths, header/delimiter/nonzero-padding checks, out-of-range values, and
content encrypted and decrypted under one recovered key with an accepted and a rejected padding.

Implicit rejection does not make CBC authenticated: content decrypted under a substitute may
pass CBC padding and return unauthenticated bytes, as under any wrong key.
[XMLEnc 1.1 §6.1.2](https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-bleichenbacher-attack)
warns that fallback keys do not defeat CBC-based chosen-ciphertext attacks. Prefer RSA-OAEP
with authenticated content; legacy CBC requires external authentication.

The generic part of this mechanism (fixed-length RSAES-PKCS1-v1_5 decryption with implicit
rejection) is moving to the shared `structured-pkix` crate
([signature-primitives#405](https://github.com/structured-world/signature-primitives/issues/405));
this crate keeps the XML Encryption key-width adaptation and its provider integration.
