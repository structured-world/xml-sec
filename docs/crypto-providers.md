# Cryptographic providers

## Capability Summary

This summarizes adapter capabilities, not policy permission or FIPS approval.
Exact algorithm/parameter and key constraints below still apply. Query
`CryptoProvider::supports` for the actual operation before admission; an
unsupported operation never selects another engine.

| Operation | RustCrypto (default) | AWS-LC FIPS (optional) | PKCS#11 (optional) |
| --- | --- | --- | --- |
| Streaming digest | Yes | Supported SHA-1/SHA-2/SHA-3 subset | Token mechanisms, serialized session |
| XML signatures | RSA, DSA, ECDSA, HMAC, EdDSA; opt-in PQ | Restricted RSA/ECDSA parameter sets | Token RSA PKCS#1/PSS parameter sets |
| Certificate/CRL verification | Implemented signature families | Supported RSA PKCS#1/PSS/ECDSA subset | Not advertised |
| Content encryption | AES; explicit optional compatibility mechanisms | AES-128/256 CBC/GCM | Not advertised |
| Incremental content encryption | Every algorithm it encrypts with | Not advertised | Not advertised |
| Content decryption | Same implemented cipher families | AES-128/256 CBC/GCM | Token AES-CBC/GCM |
| Incremental content decryption | Every algorithm it decrypts with | Not advertised | Not advertised |
| Wrap / unwrap | AES and optional compatibility wraps | AES-128/256 | Token AES unwrap; wrapping not advertised |
| RSA transport / recovery | OAEP and optional legacy RSA-1.5 | Supported matching-digest OAEP | Token OAEP recovery, not transport |
| Agreement | ECDH, X25519/X448 and bounded finite-field DH | Not advertised by this adapter | Token P-256/P-384/P-521 ECDH |
| KDF | HKDF, PBKDF2, ConcatKDF, legacy DH KDF | Not advertised by this adapter | Not advertised |
| KEM | Opt-in ML-KEM | Not advertised | Not advertised |

Protected-container parsing is separate from native operation dispatch and may
use RustCrypto. The [feature guide](features.md) records the temporary official
AWS dependency pair constraint and supported build combinations. Neither native
provider selection nor container import claims an entirely FIPS-approved secret
processing path. The CLI does not expose PKCS#11 credential/module selection.

## Optional PKCS#11 external keys

The `pkcs11` feature enables the `cryptoki` adapter. Load and initialize
the module explicitly, then create `provider::pkcs11::Pkcs11Provider` from that
module and a caller-selected slot and call `login`. The adapter opens a read-only
session: cryptographic operations and transient session objects do not require
token-write access. The core never discovers a
module, reads a PIN from configuration, initializes a token, or retries credentials.
Keep the module loaded until worker threads have stopped: native modules can
register thread-local cleanup callbacks that must run before library unloading.

Resolve persistent objects by exact binary `CKA_ID` with `rsa_private_key`,
`rsa_public_key`, `aes_key`, or `agreement_key`. Ambiguous IDs are rejected.
RSA PKCS#1 v1.5 signatures/verification with SHA-1/224/256/384/512, RSA-OAEP
recovery, AES-CBC/GCM decryption, AES key unwrap and P-256/P-384/P-521 ECDH run
in the token. Private RSA/EC attributes are never
read. AES-unwrapped content keys are sensitive, non-extractable session objects;
`RecoveredContentKey::into_key` rejects their export. ECDH returns the derived
shared secret for an explicitly selected subsequent KDF, not the private scalar.
RSA-OAEP recovery uses token-side `C_Decrypt`, validates the recovered CEK width,
then imports it as a non-extractable session object. The transient host CEK is
zeroized on success and failure. This is not a guarantee that RSA-recovered
symmetric bytes never enter host memory; private RSA key material never does.

Pass the provider to the existing XML operation context. Use
`PrivateKeyDecryptor::provider_key`, `OpaqueContentKeyResolver`, or
`OpaqueKekDecryptor` for RSA recipients, direct opaque CEKs, or opaque KEKs.
One immutable operation policy still controls acceptance; token `CKA_SIGN`,
`CKA_VERIFY`, `CKA_DECRYPT`, `CKA_UNWRAP` and `CKA_DERIVE` enforce key usage
independently. A handle is bound to its exact provider instance, not just the
engine name. Clones share a serialized session; independent instances use
independent sessions. There is no fallback to software keys or another engine.
Selection is currently through the library API; the CLI does not discover modules
or accept token credentials.

Mechanism enumeration cannot prove support for every parameter combination.
For example SoftHSM rejects SHA-256 OAEP parameters despite listing OAEP; this
is an explicit unsupported-parameters result, not permission to downgrade to
SHA-1. Operational errors expose typed redacted classes, never raw module
diagnostics or credentials. An explicit invalid-ciphertext result maps to
`AuthenticationFailed`; a module's generic failure remains an operational error,
not proof of a bad authentication tag. Both paths release no plaintext.
RSA-PSS signing/verification supports SHA-1/256/384/512 with independent
MGF1 SHA-1/224/256/384/512 and explicit salt length, when the token accepts
the selected parameters. SHA-224/SHA-3 PSS message digests are not advertised
because the adapter does not expose matching combined token mechanisms.
ECDSA signing, certificate/CRL verification,
private software key import, raw symmetric encryption, and KDF execution are
not advertised by this adapter.

Run `cargo run -p xml-sec-tools -- pkcs11-tests /absolute/path/to/libsofthsm2.so` for the
integration suite, or add `--workspace` for all workspace tests with this
feature. The harness creates and removes its own token store and cannot reset
tokens from a normal SoftHSM configuration. Tests cover complete XML signature
and encryption pipelines, usage restrictions, wrong PINs, tampering, stale
objects, provider binding and concurrent operations. CI runs both parser
backends and differential mode against this same harness.

RustCrypto is the default provider, compiled by the `rustcrypto` feature. A
verification-only build without it (`xmldsig` alone) carries no RSA, DSA,
elliptic-curve, EdDSA, HMAC or digest backend: an application that ships its
own primitives implements `CryptoProvider` and passes it to
`VerifyContext::provider`. Its `verify` receives the key's SPKI from
`VerifyingKey::verification_spki`, after the core has read that key, checked
it against the operation policy and framed `SignatureValue` for its width.
`KeyValue` keys reach it as their canonical DER `SubjectPublicKeyInfo`.

Enable `aws-lc-fips` to additionally compile the official
`aws-lc-rs` wrapper with its `fips` feature and without its default features. This
links the AWS-LC FIPS module, not the ordinary AWS-LC module. It requires the native
toolchain described in the [AWS build requirements](https://aws.github.io/aws-lc-rs/requirements/index.html).

Provider choice is explicit operation context, independent of the immutable security
policy. Pass `AwsLcFipsProvider` to `SignContext::provider`, `VerifyContext::provider`,
`EncryptedDataBuilder::provider`, or `DecryptContext::provider`. Use
`KeyInventory::signing_key_with_provider` and
`KeyInventory::decryption_resolver_with_provider` to import private material directly
into the chosen engine. Native private handles reject use through another provider;
public SPKI bytes can be verified by either engine. There is no automatic fallback.

Key-container decoding remains a distinct inventory import boundary: encrypted
PKCS#8 and PKCS#12 password-based container processing uses RustCrypto MAC, KDF
and cipher primitives, with PKCS#12 framing read by the shared container reader. Selecting AWS-LC does not turn that importer into an approved FIPS service.
RSA key-container codecs use current RustCrypto `pkcs1`/`pkcs8` types through
`rsa_encoding::{RsaPrivateKeyEncoding, RsaPublicKeyEncoding}` extension traits.
These traits operate on the RustCrypto `rsa` keys, whose bundled encoding feature
stays disabled: public keys are read by the shared PKIX reader under the
operation's resource account, and explicit PSS key parameters, which the bare
key type cannot retain, are refused rather than discarded. RSA validation,
arithmetic and blinding remain in `rsa`; RSAES-PKCS1-v1_5 implicit rejection is
the shared `structured-pkix` primitive over that private operation; operation
dispatch still belongs to `CryptoProvider`. Private serialized-component buffers
and DER/PEM output documents are zeroized. This narrow adaptation does not fork
the RSA engine or introduce a second cryptographic implementation.
The CLI's generic `--privkey-pem`/`--privkey-der` options also preserve traditional
RSA PKCS#1 and EC SEC1 containers independently of the provider. Traditional
OpenSSL encrypted PEM is decrypted at this same container boundary. Normalization
is resource-bounded; selecting AWS-LC still imports the resulting key into its
native handle without falling back to RustCrypto for the requested operation.
Explicit `--pkcs8-pem`/`--pkcs8-der` options remain PKCS#8-only. Missing or incorrect
passwords are terminal, including during lax key search.
Applications requiring an exclusively native secret-processing boundary should supply
plain PKCS#8 directly to `AwsLcSigningKey::from_pkcs8_der` or
`AwsLcRsaPrivateKey::from_pkcs8_der`, rather than using protected-container import.

The native `xmlsec1` accepts `--crypto aws-lc-fips` when this feature is compiled.
Without it, that selection is an explicit unavailable-provider error.

## Digests

Every provider implements `CryptoProvider::begin_digest`, which returns a
provider-owned `DigestState`: input is absorbed in order across any number of
`update` calls, and `finalize` writes the digest to an inline buffer, once. The
one-shot `digest` is a provided method built on it, so an engine implements hashing
once. Custom providers implement `begin_digest`; it replaces the former required
`digest`.

`begin_digest` receives the operation's `Memory`. A provider puts its state on the
heap with `charged_digest_state`, which admits the whole block first, keeps the
charge as long as the state and turns an allocator refusal into an error. A refusal
is `ProviderError::Resource`: it ends the operation with that cause and is never
reported as an unsupported algorithm or a digest mismatch. Sessions, CMS, XAdES and
detached payloads charge the caller's execution; plain signing and verification,
which hold one state per Reference, use an account of their own without a ceiling.
A PKCS#11 result passes through a buffer that `cryptoki` allocates itself: its width
is admitted with the state, before the token operation starts, but that one
allocation cannot report a refusal.

XMLDSig Reference processing streams the final transform output into this state
for both signing and verification: a final node set is canonicalized straight
into the digest in bounded chunks and final octets are hashed in place, so a
Reference never holds its whole canonical output unless the caller asked for
pre-digest data. The facade checks the advertised capability before starting and
the algorithm's output width after finalizing. An `update` or `finalize` failure
reaches the caller as the original typed provider error; the canonical output
limit still refuses at the first byte past the policy ceiling.

A provider may serialize its other operations while a digest is live. PKCS#11
runs `C_DigestInit`/`C_DigestUpdate`/`C_DigestFinal` on the provider's serialized
session and holds that session until the digest finishes; an abandoned digest is
finished when dropped, so the session stays usable for the next operation.

An operation that reads its document in one pass digests all of its References at the
same time. It needs `ProviderCapability::ConcurrentDigests`, and refuses a provider
without it by name.

## Incremental Encryption

`CryptoProvider::begin_encryption` returns a provider-owned `EncryptionState`. `update`
encrypts the plaintext that comes next, and `finalize` writes what is left: the padding or
the authentication tag, where the algorithm has one. Together they write the octets that `encrypt_data_with_parameters`
returns for the same algorithm and parameters. For AES and Triple DES these begin with the
IV or nonce that the provider generated. For ChaCha20 and ChaCha20-Poly1305 the nonce is one
of the parameters, which the XML carries, and is not written. The output buffer of
`update` has room for its input and `MAX_ENCRYPTION_OVERHEAD` more octets. A provider puts
the state on the heap with `charged_encryption_state`, which accounts for it as
`charged_digest_state` does.

The method is provided and refuses every algorithm, so a custom provider compiles
without it. One that implements it advertises
`ProviderCapability::IncrementalEncryption` for each algorithm. Of the bundled
providers RustCrypto does; AWS-LC FIPS and PKCS#11 do not, and
`encrypt_streamed` refuses them by name rather than using another engine.

## Incremental Decryption

`CryptoProvider::decrypt_stored` reads a `StoredCiphertext` in pieces, from its start as
often as it asks, and writes the plaintext to a `PlaintextWorkspace`. The workspace is
private to the operation, so what is written there is not released. Still, for an algorithm
with an authentication tag (AES-GCM, ChaCha20-Poly1305) a provider writes nothing before it
has checked the tag, and checks that the ciphertext it then decrypts is the one it checked.
The CBC algorithms and ChaCha20 have no tag: their plaintext is written as it is decrypted,
and success says nothing about its integrity. A failure of either argument is
`ProviderError::LentStorage`; the operation knows the cause and reports it whatever the
provider returns.

This method, too, is provided and refuses every algorithm.
`ProviderCapability::IncrementalDecryption` advertises it for each algorithm. RustCrypto
implements it; AWS-LC FIPS and PKCS#11 do not, and `decrypt_streamed_with_storage` refuses
them by name.

## Mechanisms

With `experimental-pq`, RustCrypto provides ML-KEM-512/768/1024 through
`CryptoProvider::{import_encapsulation_key, import_decapsulation_key,
encapsulate_key, decapsulate_key}` and opaque recipient handles. Generation and
encapsulation use the selected provider's CSPRNG; unavailable providers never
fall back to RustCrypto. The bundled provider compiles that CSPRNG only with
`xmldsig-sign`, so without it RustCrypto advertises decapsulation but not
encapsulation. AWS-LC FIPS and PKCS#11 do not advertise these KEM paths.
Private keys and shared secrets use zeroizing storage and redacted diagnostics.

`RustCryptoMlKemPrivateKey` imports all [RFC 9935 section 6](https://www.rfc-editor.org/rfc/rfc9935.html#section-6)
PKCS#8 forms: seed, expanded, and combined. Combined keys must be consistent;
expanded-only keys cannot export a seed that was never supplied. SPKI uses the
exact parameter-set OID, absent parameters, and fixed-width raw public key.
Malformed framing fails before private-key execution. Valid-width invalid
ciphertexts retain FIPS 203 implicit rejection: no validity bit is exposed.

Library operation policies deny KEM by default. Add the required parameter set
to `KeyEstablishmentPolicy::encapsulation_algorithms`; the same typed policy
also bounds encapsulation attempts and retained bytes. Attempts, including
provider failures, consume one monotonic operation allowance shared with
agreement and derivation. Raw provider primitives do not grant XML permission.
All imported donor key/signature/encryption vectors are exercised offline;
setting `OPENSSL_BIN` additionally enables reciprocal OpenSSL testing.

With `xmlenc`, RustCrypto exposes X25519, X448 and P-256/P-384/P-521 ECDH through
`CryptoProvider::agree_key`, using opaque `RustCryptoX25519Key`,
`RustCryptoX448Key` and `RustCryptoEcdhKey` handles. ECDH validates peer points and
preserves fixed-width shared secrets; X25519 and X448 reject noncontributory
peers, including noncanonical low-order aliases. `RustCryptoX448Key::from_pkcs8_der`
imports RFC 8410 keys with absent algorithm parameters and binds any included
public key to the scalar. These handles do not expose
private-key bytes. Returned shared-secret bytes belong to the caller, which must
retain them in zeroizing storage until derivation finishes.

The pinned X448 corpus includes three decryptable HKDF vectors and two
ConcatKDF vectors whose AES-128-GCM declaration conflicts with a wrapped
32-byte content key. Tests verify the latter's X448 derivation and AES-KW
integrity, then require the public operation to reject the incompatible key
width. This is an intentional exact-key contract rather than libxmlsec1's
implicit truncation of surplus key material, not missing ConcatKDF support.
The nine P-256 ConcatKDF vectors (SHA-1, SHA-2 and SHA-3) have the same
surplus-key conflict; their independent wrapping-key recovery is also checked.

`RustCryptoDhKey` adds finite-field DH with explicitly supplied p/q/g/private
components. Import borrows the shared `KeyEstablishmentBudget` and selected
provider's randomness. Prime checks use bounded independent Miller-Rabin bases;
domain/order and peer-subgroup checks precede private exponentiation. The handle
preserves the modulus-width shared secret, including leading zero octets. This is
probable-prime validation, not proof of generation provenance or FIPS approval.
DH is denied by default. Granting it does not disable the policy's default
2048-bit modulus and 224-bit subgroup minima; legacy domains need explicit
lower minima, which are rechecked under the policy of every consuming operation.
Finite-field modular work and boxed workspace consume the same monotonic
operation allowance as agreement and derivation, including failed attempts.

`CryptoProvider::derive_key` supports HKDF extract-and-expand with
HMAC-SHA-1/224/256/384/512, preserving salt, info and requested output length.
The [RFC 5869 section 2.3](https://www.rfc-editor.org/rfc/rfc5869.html#section-2.3)
output bound is checked before output allocation. Primitive capability is not
XML operation support or policy permission: callers must enforce their operation
policy and cumulative resource budgets before dispatch.

RustCrypto also provides Camellia-CBC and Camellia key wrap at 128/192/256
bits, and ChaCha20/ChaCha20-Poly1305 with their transported nonce, counter
and associated-data parameters. These algorithms require explicit typed
operation-policy permission; they are not additions to the secure defaults.
Raw ChaCha20 is unauthenticated and cannot select between distinct candidate
keys. Direct KEM composition requires explicit external-authentication
permission. ChaCha20-Poly1305 provides authenticated decryption. The reader
accepts both the unqualified parameters in RFC 9231 §§2.6.7-2.6.8 and the
namespaced draft form; the writer emits the latter for compatibility with
libxmlsec1, which does not accept the RFC example form.
CLI encryption preserves a template's nonce in either accepted namespace form
and adds a generated nonce only when the template does not contain one.
AWS-LC FIPS and PKCS#11 do not advertise these mechanisms and never fall back
to RustCrypto. The selected Camellia 0.2.1 implementation uses secret-indexed
S-box lookups; it is not a constant-time or FIPS-approved implementation.
Use it only where the application's threat model permits that implementation
and unauthenticated CBC, rather than assuming interoperability proves security.

The same provider also implements PBKDF2 with explicit HMAC-SHA-1/224/256/384/512
PRFs and ConcatKDF with SHA-1/224/256/384/512 and SHA3-224/256/384/512.
With `legacy-algorithms`, ConcatKDF additionally supports MD5 and RIPEMD-160;
capability does not grant operation-policy permission. PBKDF2 accepts positive iteration
counts without truncating the API's 64-bit value. ConcatKDF preserves arbitrary
MSB-first context bit strings through `KdfContext::Bits`; malformed padding is
rejected rather than silently hashing storage octets. SHA framing uses RustCrypto
compression, with no per-block concatenation allocation. These primitive APIs
do not themselves resolve `AgreementMethod`, `DerivedKey`, or external resources.
SHA-3 partial octets use the [local RustCrypto adaptation](sha3-patch.md),
validated against every bit-oriented NIST ShortMsg vector at all four widths.
Its padding permutations are charged before provider execution, including
rate-boundary crossings. Byte-oriented behavior is checked against unmodified
RustCrypto; no second production hash implementation is used.

The legacy DH KDF uses `KdfContext::LegacyDh` to keep the consuming algorithm URI
and decoded nonce distinct. Decimal KeySize is derived from the requested output
width; the two-character uppercase counter is bounded to 255 digest blocks.
This follows [XMLEnc 1.1 section 5.6.2.2](https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-DHKeyAgreementLegacyKDF),
including the corrected example digest in [erratum E01](https://www.w3.org/2008/xmlsec/errata/xmlenc-core-11-errata.html).
KDF capability does not imply finite-field DH key-agreement capability.

`xmlenc::parse_key_derivation_method` validates the ConcatKDF, PBKDF2 and
libxmlsec1 HKDFParams XML layouts under the operation's XML/metadata policy.
`KeyDerivationMethod::parameters` rejects a contradictory explicit KeyLength.
ConcatKDF retains both the unpadded combined bit string and individual field
boundaries for application-specific algorithm/party identity validation, without
duplicating field buffers. Parsing parameters is not permission to execute them.

`KeyDerivationMethod::derive_key` uses a caller's shared `KeyEstablishmentBudget`
to check the compiled `KeyEstablishmentPolicy` before provider dispatch. The
same policy type is composed into encryption and decryption policy snapshots.
Its default permits SHA-2 KDFs and ECDH/X25519 agreement, not X448, legacy DH or SHA-1;
those require explicit grants independent of primitive capability. Budgets count
conservative SHA compression blocks (including HMAC framing), not just PBKDF2
iterations, and reserve cumulative shared-secret and derived-key output bytes
before allocation.
Every recipient and retry in an enclosing operation must share the budget;
provider failures do not refund it. Returned derived keys use zeroizing storage.

`DerivedKeyDecryptor::content` and `DerivedKeyDecryptor::wrapping` bind parsed
KDF parameters and borrowed application secrets to an explicitly selected
content or wrapping algorithm. `DerivedKeyInput` accepts borrowed secret bytes
or a caller-owned opaque agreement handle and encoded peer. Public decrypt
invokes agreement and derivation inside its
operation's key-resolution gate and uses the operation snapshot, regardless of
the policy used earlier to parse parameters. Nested resolvers must forward the
same `KeyCandidateBudget`; its `derive_key` and `agree_and_derive` methods retain cumulative KDF usage
across sources and failed attempts. Agreement checks KDF permission and reserves
both shared-secret and derived-key buffers before scalar multiplication.
Wrapping-key recovery reuses the existing
policy-aware KEK path without copying the derived KEK. The complete attempt's
candidate allowance is checked before agreement or derivation, so an exhausted
unwrap allowance does not initiate unusable KDF work. Parsed `DerivedKey`
descriptors are matched against the explicit request before provider dispatch;
`MasterKeyName` is read under the policy's `xml.key_names` (white space
significant by default, trimmed under `Libxmlsec1`) and requires the caller's
exact `master_key_name` association. An omitted XML method requires the request's
explicit method. Raw content-key resolvers cannot bypass a transported derivation.
Parsed `AgreementMethod` descriptors preserve originator/recipient key metadata,
KDF parameters and legacy DH nonce/digest fields. `AgreementDecryptor::content`
and `AgreementDecryptor::wrapping` bind the complete expected descriptor to
caller-owned handles, peer bytes and the consuming algorithm. Descriptor
agreement is checked before the provider runs; a raw KEK or content resolver
cannot bypass an advertised agreement source.

Nested encrypted keys resolve through the distinct
`resolve_key_encryption_keys_with_policy` callback. Its consuming algorithm is
the actual key-wrap algorithm, not a same-width content-cipher proxy. Every
level shares the operation budget; a key an implicitly rejecting recovery
yielded unwraps or fails exactly as any key does, so no level reveals the
padding. Non-exportable handles are never converted into
software keys to satisfy an unsupported provider operation.

`EncryptedDataBuilder::derived_key` retains an explicit KDF request and a
zeroizing secret; `agreement_key` takes an owned opaque handle and public peer.
For ECDH-ES, the caller supplies a fresh sender pair for each message and exports
its public role before transferring the private handle. The builder consumes
that handle once at actual agreement dispatch, also across clones or failed
agreement attempts; policy and capability rejection do not consume it. This
enforces the per-message lifetime required by XMLEnc 1.1 section 5.6.4 without
implicitly selecting a key-generation engine or exporting a provider's secrets.
Both defer cryptographic execution to the operation's key-resolution gate.
Replacing the builder policy therefore affects the actual derivation, rather
than accepting a key generated under an earlier policy. Direct raw content keys
are borrowed during execution, not cloned for encryption. Generated keys and
derived outputs are zeroized on success and error paths. `derived_key` emits an
XML `DerivedKey` descriptor; the matching master material remains request-owned.
`KeyDerivationMethod::to_xml` preserves ConcatKDF field bit boundaries and checks
metadata and output size before allocating the serialized result. The final
EncryptedData serializer preflights escaped output size and streams base64 with
a fixed scratch buffer rather than copying the entire ciphertext encoding.
`agreement_key` emits `AgreementMethod` and its KDF descriptor. Public key role
metadata may be omitted when the agreement keys are explicitly supplied by
application context, as permitted by XMLEnc 1.1 section 5.6.
`KA-Nonce` is preserved in descriptor matching and enters the legacy DH KDF
exactly as specified in section 5.6.2.2. Explicit KDFs consume their declared
salt/context fields; xml-sec does not invent an extra nonce concatenation.
Applications requiring fresh output with the same agreement keys must vary
those explicit KDF inputs as well, not merely the transported nonce.

Reciprocal tests against libxmlsec1 cover all five SHA-1/SHA-2 families for PBKDF2,
HKDFParams and byte-aligned ConcatKDF fields. The four SHA-3 ConcatKDF families
also run reciprocally with byte-aligned fields. Non-octet-aligned ConcatKDF follows
[XMLEnc 1.1 section 5.4.1](https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-ConcatKDF)
and has separate exact-bit tests: libxmlsec1's `xmlSecTransformConcatKdfParamsReadsBitsAttr`
rejects such fields, so that donor limitation is not imposed on xml-sec.
Reciprocal ECDH tests additionally execute XML agreement with P-256, P-384 and
P-521 keys and ConcatKDF against libxmlsec1, in both directions.

Pinned donor ciphertext also exercises complete P-384/P-521 ConcatKDF and
P-256 HKDF decryption. All four Phaos legacy DH documents are decrypted and
compared with the original payment document. The Phaos DER private-key file
is truncated in the donor itself; tests use the complete published p/q/g/x
from its unchanged `key.txt` instead. These tests grant legacy DH, SHA-1 and
legacy content algorithms explicitly, without broadening product defaults.

`cargo run -p xml-sec-tools -- donor-fixtures --xmlenc-corpora` imports the complete
Merlin, Phaos and Aleksey directories and their shared agreement credentials.
`tests/fixtures/xmlenc/corpora.sha256` pins every imported file's bytes; tests
reject changed, missing and additional files. The all-feature
`complete_corpora_execute_every_vector_exactly_once` test records results only
after executing and asserting each case, then compares its exact path set with
the imported XML inventory. Auxiliary key/plaintext XML is excluded explicitly.
Malformed inputs and the verified departures below remain separate from
successful decryptions; unsupported algorithms are never counted as parity.

Merlin direct keys, RSA transport, symmetric wrapping, same-document
CipherReference and retrieved/carried EncryptedKey vectors compare complete
plaintext or replacement documents. The pinned donor's `dh0.p8`, `dh1.p8`
and `ids.p12` are truncated. Complete credentials are preserved separately in
`merlin-original-keys`, imported by `bash scripts/import-merlin-original-keys.sh`
from the [author's W3C archive](https://lists.w3.org/Archives/Public/xml-encryption/2002Mar/0008.html).
Archive SHA-256: `219d984ed14a83543d8eebc13d69178988890c2d35bc9d9115562e4d6f8055bb`.
These original credentials enable positive Merlin DH content and wrapping
checks without repairing or replacing the donor snapshot.

All ten original Merlin EncryptedData templates are executed through the native
CLI and independently through libxmlsec1, covering binary, Element and Content
data, direct keys, AES/TripleDES wrapping and RSA transport (RSA-1.5 and
RSA-OAEP, including SHA-256). The RSA template executions use independently
selected 2048-bit test credentials without weakening the CLI's key minimum.
Each ciphertext is
decrypted by the other implementation and compared with the complete expected
plaintext or replacement document.

The two Merlin `decryption-transform` documents exercise public XMLEnc payload
decryption and owned-document replacement, preserving the original signature
and the unselected ciphertext in the Except example. This is not signature
transform support: those files use the historical `2001/04/decrypt#` URI,
whereas the [Decryption Transform Recommendation, sections 2–3](https://www.w3.org/TR/xmlenc-decrypt/)
specifies `2002/07/decrypt#XML`. The libxmlsec1 test script excludes both
signature-transform examples; their XMLDSig transformation is not an oracle
parity pass.

The original DH-to-TripleDES-wrapped-HMAC signature also verifies end-to-end.
For the direct DH-HMAC document, explicitly binding the HMAC-SHA256 URI and
256-bit key length to the legacy KDF yields a nonmatching archive signature.
Independent OpenSSL DH/HMAC and libxml2 canonicalization checks confirmed this
result. Tests preserve the original rejection and verify a positive in-memory
counterpart changing only SignatureValue to the independently computed tag.
This does not claim successful verification of the unmodified direct document:
[XMLEnc 1.1 section 5.6.2.2](https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-DHKeyAgreementLegacyKDF)
defines EncryptionMethod binding, not an implicit mapping to SignatureMethod.

Direct PBKDF2 and HKDF donor vectors cover all five SHA-1/SHA-2 PRFs, including
wrong-secret authentication failures. The PRF-only HKDF descriptor also
exercises omitted optional parameters. A pinned RFC 5114 DH-ES credential pair
decrypts the ConcatKDF/AES-128-KW/AES-128-GCM donor document end-to-end.
The ECDH-PBKDF2 recipes request a
32-byte session key while selecting AES-128-GCM. The public API intentionally
refuses that surplus key material rather than silently truncating it; separate
primitive comparisons verify the original KDF, unwrap and full plaintext.
This exact-key requirement is a product invariant, not a claim that XMLEnc
mandates our particular error reporting.

Aleksey RSA transport checks include every pinned OAEP/MGF combination, both
independent keys in the two-EncryptedKey document, and the certificate-selector
metadata vectors with explicitly caller-selected private keys, matching the
donor's decrypt invocation. This does not claim certificate trust validation
or certificate-based private-key lookup. ISO-8859-1 Element and Content vectors
run through the public byte-input and owned-document replacement APIs rather
than being loaded as UTF-8 strings.

The key-establishment acceptance tests in `xmlenc_encrypt_xmlsec1` require the
independent oracle, including local runs: an unavailable oracle is a setup
failure, not a successful skipped check. Install it with
`cargo run -p xml-sec-tools -- install-xmlsec1` (it requires the libxml2 and libxslt development files, so
the oracle includes the XSLT transform), then set `XMLSEC1_BIN` to the reported
installation's `bin/xmlsec1`. Set `DYLD_LIBRARY_PATH` (macOS) or
`LD_LIBRARY_PATH` (Linux) to that installation's `lib` directory when required
by the dynamic loader. CI provisions the same oracle. Run with
`cargo nextest run -p xml-sec-cli --test xmlenc_encrypt_xmlsec1`.

`parse_hkdf_agreement_method` separately adapts the
[RFC 9231 section 2.8.1](https://www.rfc-editor.org/rfc/rfc9231.html#section-2.8.1)
HKDF layout. Its salt, initial key material and KA-Nonce are hexadecimal;
its worked-example KeySize is an octet count, not EncryptionMethod's bit count.
Both the hash URI described by the text and the HMAC URI used by its example
normalize to one HKDF PRF. An absent initial key material value requires an
explicit caller request; simultaneous XML and caller values are rejected.
This adapter does not resolve asymmetric agreement keys or external resources.

RustCrypto implements all nine fixed RSA-PSS SHA-1/SHA-2/SHA-3 signature URIs
and parameterized `rsa-pss` via `SignatureAlgorithm::RsaPss(RsaPssParameters)`.
Message hash and MGF1 hash may differ; salt length is exact, including zero,
and must fit the RSA modulus. XML defaults are SHA-256, digest-sized salt and
trailer 1 ([RFC 9231 section 2.3.9](https://www.rfc-editor.org/rfc/rfc9231.html#section-2.3.9)).
SHA-1 in either hash requires explicit legacy policy permission. Fixed URI
variants reject parameters rather than silently overriding their contract.
The narrow [local padding adaptation](rsa-pss-patch.md) retains `rsa` arithmetic.

`legacy-algorithms` adds RustCrypto MD5/RIPEMD-160 signatures and digests, AES-192
content encryption and key wrap, TripleDES content encryption and CMS wrap, and RSA-1.5
transport. All operations still go through `CryptoProvider` and require explicit library policy
permission. The AWS FIPS adapter reports these optional mechanisms unavailable; compiling both
providers never falls back to RustCrypto. This describes the adapter's supported operations, not
every primitive present in the underlying AWS-LC library or an approved-service claim.

The AWS provider supports SHA-1/SHA-2 and SHA3-256/384/512 digests; RSA PKCS#1 v1.5
signing with SHA-256/384/512 and verification with those digests or SHA-1; native
RSA-PSS signing/verification with SHA-256/384/512, matching MGF1 and digest-sized salt;
ECDSA curve/digest combinations exposed by AWS-LC; AES-128/256 CBC and GCM;
AES-128/256 key wrap; and RSA-OAEP with SHA-1/256/384/512 when MGF uses the same
digest. RSA-OAEP labels are preserved. Certificate and CRL verification uses DER
ECDSA encoding rather than XMLDSig's fixed-width encoding. RSA-PSS certificate, CRL,
CMS and RFC 3161 token signatures verify natively with the same PSS profiles as
XML signatures, within an `id-RSASSA-PSS` issuer key's own restrictions.

SHA3-224, DSA, HMAC signatures, EdDSA, post-quantum signatures, RSA-PSS profiles
with another MGF1 digest or salt length, mixed-digest OAEP, and unavailable ECDSA
combinations return unsupported errors, never a signature mismatch or another
backend's answer. Consult `CryptoProvider::supports` before requesting a mechanism; actual
key parameters are checked at import/use as well. RSA PKCS#1 verification supports
2048-8192-bit moduli, including certificate and CRL issuer keys. Keys outside this
native range return unsupported rather than a signature mismatch, even when caller
policy permits their size. Availability never overrides policy.

## FIPS boundary

Linking a FIPS module is not certification of xml-sec or of the caller's application.
The exact module version, validated operating environment, approved service, and
deployment requirements must match the applicable AWS security policy and validation.
`AwsLcFipsProvider::module_version` and `fips_module_version` expose the linked
module's own version information for deployment diagnostics.
The module also exposes mechanisms that are not approved services. This adapter does
not attest an approved-service indicator or relax algorithm policy based on its name.
See [AWS-LC FIPS documentation](https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/FIPS.md)
and [supported platforms](https://aws.github.io/aws-lc-rs/platform_support.html).

Default pure-Rust builds and the alloc-only XML-input path remain independent of this
optional native dependency. Tests compare supported primitives between engines and
exercise complete XML operation paths, malformed inputs, tampering, and provider binding.
