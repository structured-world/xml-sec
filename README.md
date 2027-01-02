# xml-sec: Pure Rust XML Security

[![crates.io](https://img.shields.io/crates/v/xml-sec.svg)](https://crates.io/crates/xml-sec)
[![docs.rs](https://docs.rs/xml-sec/badge.svg)](https://docs.rs/xml-sec)
[![CI](https://github.com/structured-world/xml-sec/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/structured-world/xml-sec/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/rustc-1.92%2B-blue.svg)](https://www.rust-lang.org)
[![License](https://img.shields.io/crates/l/xml-sec.svg)](https://github.com/structured-world/xml-sec/blob/main/LICENSE)

Pure Rust XML Security for **XMLDSig**, **XML Encryption**, **C14N**, **SAML 2.0**, and
**X.509**, built to replace libxmlsec1 workflows without a C toolchain or system libraries.

**No C dependencies in the default build. No CMake. No system XML or crypto packages.
Just `cargo add xml-sec`.**

## Why xml-sec?

- **End-to-end XML security**: sign, verify, encrypt, and decrypt through public Rust APIs.
- **Modern signature algorithms**: curve-independent ECDSA with SHA-2/SHA-3, Ed25519/Ed448
  with context/prehash variants, opt-in experimental ML-DSA/SLH-DSA through `CryptoProvider`,
  and opt-in verification of Ukrainian DSTU 4145 signatures.
- **Experimental post-quantum key establishment**: ML-KEM-512/768/1024 through RustCrypto,
  RFC 9935 key encodings, and libxmlsec1-compatible HMAC/AES encapsulation workflows.
  Recipient encapsulation is not sender authentication; explicit policy permission is required.
  Direct KEM-to-CBC additionally requires caller-owned external authentication; GCM is the safe default path.
- **SAML-ready primitives**: enveloped signatures, encrypted assertions, X.509 keys, XPath,
  canonicalization, same-document XPointer references, DTD/`xml:id` IDs, and namespace-scoped ID registration.
- **Pure Rust deployment**: RustCrypto, shared structured PKIX/CMS primitives, and selectable Rust XML backends replace
  the libxml2/OpenSSL-style native dependency stack.
- **Optional AWS-LC FIPS provider**: select a native cryptographic engine explicitly through
  the same provider contracts, without silent fallback to RustCrypto.
- **Large documents in one pass**: sign, verify, encrypt and decrypt a document while it is read,
  in memory that does not grow with it and with the results of the operations on whole documents.
  See [documents read in one pass](docs/xmldsig.md#documents-read-in-one-pass).
- **Fail-closed security policy**: typed immutable policy controls algorithms, trust, XML parsing,
  transforms, external resources, and cumulative operation budgets.
- **Identity-bound verification evidence**: bounded multi-signature reports, explicit trusted-key
  requests, and expected-element coverage checks resist signature wrapping and stale-document reuse.
- **Scoped authenticated reference replay**: inspect original SignedInfo/Manifest instructions
  and stream transform output with the original timestamp canonicalization parameters,
  using independently bounded current-query work without repeating verification,
  without conflating instruction authentication, historical digest validity and signer trust.
  See [scoped reference replay](docs/xmldsig.md#scoped-authenticated-reference-replay).
- **xmlsec1 interoperability**: a native `xmlsec1` CLI surface plus deterministic offline
  compatibility corpora and generated parity ledgers.
- **Encoding-aware XML input**: strict bounded decoding for UTF-8, UTF-16, UTF-32, and supported
  legacy XML encodings before backend-independent semantic parsing.
- **Reusable safe-Rust XSLT 1.0 engine**: an isolated workspace crate with explicit resolver,
  clock, extension, and resource capabilities.

## Install

```sh
cargo add xml-sec
```

Default features provide C14N, XMLDSig, XMLEnc, and the `xmloxide` XML backend. Adding the crate as
a dependency builds the library. The native CLI is a separate workspace package,
so TOML configuration dependencies never enter the core library:

```sh
cargo install --git https://github.com/structured-world/xml-sec xml-sec-cli
xmlsec1 version
```

Applications can build only the capabilities they need. `xmldsig` verifies;
`xmldsig-sign` adds signing and private-key import. Choose one of the two
declarations.

Verification only, with no private-key import, password derivation or randomness source:

```toml
xml-sec = { version = "0.14", default-features = false, features = ["xmldsig", "c14n", "xml-backend-xmloxide"] }
```

Verification and signing:

```toml
xml-sec = { version = "0.14", default-features = false, features = ["xmldsig-sign", "c14n", "xml-backend-xmloxide"] }
```

See [feature and provider qualification](docs/features.md) for supported combinations,
feature implications, native-provider setup and reproducible minimal-build checks.

The [documentation index](docs/README.md) links the policy-bound Rust API,
executable examples, deployment/schema reference and libxmlsec1 migration guide.
Source-tree guides identify unreleased APIs; use matching versioned rustdoc for
a published dependency. C source and binary ABI compatibility are not delivered.

## Capabilities

| Area | Available today |
|------|-----------------|
| Canonicalization | Canonical XML 1.0/1.1, Exclusive C14N, comments, and document subsets |
| XML signatures | XMLDSig signing and verification, RSA-PSS/PKCS#1, DSA/ECDSA/HMAC, XPath and [OPC Relationship transforms](docs/relationship-transforms.md), `Manifest`, `KeyInfo`, and caller-provided references |
| Optional XSLT transform | `xslt`: the XMLDSig XSLT transform on the safe-Rust XSLT 1.0 engine, without external resources and within operation-wide XSLT limits |
| XML encryption | AES-CBC/GCM, RSA-OAEP, AES Key Wrap, opt-in Camellia-CBC/Key Wrap and experimental ChaCha20/Poly1305 profiles, ECDH/X25519/X448/DH, bounded KDFs, referenced ciphertext, nested recipients, and Element/Content replacement |
| Optional compatibility algorithms | `legacy-algorithms`: MD5/RIPEMD-160 signatures and digests, AES-192, TripleDES-CBC/CMS wrap, and RSA-1.5 transport; library policy denies these by default |
| XAdES | [`xml-sec-xades`](https://crates.io/crates/xml-sec-xades), a separate package: B-B, B-T, B-LT and B-LTA validation of verified signatures, including detached, parallel and countersigned ones, over the document's own timestamps and validation material; caller-supplied anchors, TSA policy accuracy, OCSP responders and status; nothing fetched. With `produce`, B-B creation of enveloped, enveloping, internally detached, detached and parallel signatures and countersignatures, over references the caller composes, named objects, a signed `Manifest` whose entries carry their own transforms or one the caller built, or the signature's own `KeyInfo`, with chosen namespace prefixes and placement, B-T augmentation with a TSA token the caller obtains for the request the crate encodes, B-LT augmentation with the certificates, CRLs and OCSP responses the caller supplies, and B-LTA augmentation and repeated archive renewal with TSA tokens the caller obtains, optionally after a `RenewedDigestsV2` of signed `Manifest` objects under a new digest, the ETSI TS 101 903 levels C, X, XL and A and archive renewal over a B-T signature in the EN 319 132-1 Annex A names, B-B signatures in the TS 101 903 V1.1.1, V1.2.2 and pre-EN vocabularies with their signature timestamp and validation values, the pre-EN one further through C, X, XL and A in the TS 101 903 names, and sealing of a B-LT signature with an ETSI TS 119 132-3 evidence record, or a parallel one, over a TSA token the caller obtains, each verified and assessed before it is published |
| Validation in one call | [`structured-signature`](https://crates.io/crates/structured-signature), a separate package with [its own guide](sdk/README.md): validates every signature of a document by ETSI EN 319 102-1 and reports for each what it covers, its baseline level, timestamps, trust and what was missing; each format is a feature, and another crate can add one. With `eu-trusted-lists`, authenticated EU trusted lists (ETSI TS 119 615) from the LOTL through its pivots to the national lists, over bytes the caller fetches and keeps |
| CMS | `cms`: the selected provider behind RFC 3161 timestamp and CMS signature checks |
| X.509 | Certificate key extraction, chain validation, complete and delta CRLs, required key authorization by default, and typed trust evidence |
| Key management | Caller-owned named inventory, usage-restricted keys, xmlsec `keys.xml`, encrypted PKCS#8, and bounded RustCrypto-backed PKCS#12 import |
| SAML 2.0 | Signed assertions and encrypted-assertion workflows covered by integration tests |
| XML input | Strict bounded byte decoding, entity/depth/node limits, stable node identities, and generation-safe mutation |
| Crypto | RustCrypto by default; optional AWS-LC FIPS and PKCS#11 external-key adapters through provider-neutral contracts and opaque private-key handles |
| CLI | Native `xmlsec1` process interface for sign, verify, encrypt, decrypt, keys, and capability discovery |

Unsupported algorithms, unavailable provider capabilities, untrusted key sources, implicit external
I/O, malformed encodings, and exhausted budgets return explicit errors. Initial parsing, recursive
transforms, resolver work, staged mutations, and decryption retries share one operation-wide budget
instead of resetting limits inside helpers.

## Rust API

Start with [`XmlSecurity`](docs/rust-api.md): bind one caller-compiled policy set
and an explicit `CryptoProvider`, then create verification, signing, encryption
or decryption handles. Keys, expected signed targets and external bytes remain
request data; operation handles cannot replace policy or select a fallback engine.
Verification returns document/generation-bound evidence, not just a boolean.
Every operation also returns a [policy audit](docs/rust-api.md#policy-audit):
the decisions its policy made and the identity of the published snapshot it
enforced, with no document content, keys or resource bytes in it.
The existing low-level C14N, XMLDSig and XMLEnc APIs remain available.

Run `cargo run --example policy_roundtrip` from the source checkout for
policy-bound sign/verify/encrypt/decrypt and wrong-target/tamper rejection.

## XMLDSig

`examples/sign.rs` creates an enveloped RSA-SHA256 signature. `examples/verify.rs`
uses an explicitly trusted public key and checks the expected signed element:

```sh
cargo run --example sign > signed.xml
cargo run --example verify -- signed.xml \
  tests/fixtures/keys/rsa/rsa-2048-pubkey.pem invoice-2026-07
```

The signing and verification pipelines support same-document and caller-provided references,
XPath 1.0 and XPath Filter 2 transforms, XSLT transforms with the `xslt` feature, `Manifest`,
structured `KeyInfo`, and policy-controlled X.509 validation. See [XML Digital Signatures](docs/xmldsig.md) for algorithms, transform semantics,
key resolution, failure handling, and current interoperability boundaries.
See [Key management](docs/key-management.md) for inventory ownership, format import,
password handling, and CLI key-store behavior.
See [policy profiles](docs/policy-profiles.md) for trusted presets, restrictive
composition and expiring compatibility authorization.

## XML Encryption

`EncryptedDataBuilder` supports direct symmetric keys, policy-bound key derivation and
agreement, RSA-OAEP/AES Key Wrap recipients, and Element/Content document replacement:

```rust
use xml_sec::xmlenc::{DataEncryptionAlgorithm, EncryptedDataBuilder};

fn example() -> Result<(), Box<dyn std::error::Error>> {
    // Demonstration only: provision a fresh/securely managed key in deployments.
    let key = [0x42_u8; 16];
    let encrypted_data = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(key)
        .direct_key_name("application-content-key")
        .encrypt_xml("<secret>value</secret>")?;

    assert!(encrypted_data.encrypted_data_xml.contains("EncryptedData"));
    Ok(())
}
```

RSA encryption and decryption default to a 2048-bit minimum. Applications accepting legacy
keys must explicitly select a lower operation-policy minimum; importing a key does not bypass it.

Decryption supports caller-owned `CipherReference` resources, transformed key retrieval,
nested/detached `EncryptedKey`, and trusted application bindings for ConcatKDF, HKDF,
PBKDF2 and ECDH/X25519/X448/DH. No document can trigger implicit filesystem or network access.
See [XML Encryption](docs/xmlenc.md) and [crypto providers](docs/crypto-providers.md)
for key establishment, cumulative budgets, interoperability and provider capabilities.

## XML Backends

`xmloxide` and `roxmltree` are independent parsers behind one source-preserving semantic DOM.
C14N, XPath, XMLDSig, XMLEnc, and mutation code do not branch on parser-specific tree types.

Use `xml-backend-roxmltree` for a thin alternative build, or compile `xml-backends-all` to select
`Xmloxide`, `Roxmltree`, or fail-closed `Differential` parsing per operation:

```toml
xml-sec = { version = "0.14", default-features = false, features = ["xmldsig", "xmlenc", "c14n", "xml-backends-all"] }
```

```rust
use xml_sec::XmlBackend;
use xml_sec::xmldsig::VerifyContext;

# let xml = "<root/>";
let result = VerifyContext::new()
    .xml_backend(XmlBackend::Roxmltree)
    .verify(xml);
# let _ = result;
```

Runtime selection never falls back to an implementation absent from the build. Differential mode
requires both complete semantic arenas to agree on topology, expanded names, attributes,
namespaces, text, processing instructions, source order, and ranges. Each backend receives the
full configured allowance; the mode does not split one parser budget in half.

Raw-byte APIs select XML encoding from the BOM, byte signature, declaration, or trusted resolver
metadata. UTF-8 remains borrowed when possible; other supported encodings are strictly transcoded
under the same materialization ceiling. Conflicting declarations, malformed byte sequences,
ambiguous BOM-less UTF-16/UTF-32, and unsupported EBCDIC variants fail explicitly.

## Native xmlsec1 CLI

```sh
xmlsec1 list-transforms
xmlsec1 list-key-data
xmlsec1 verify --xml-backend xmloxide \
  --pubkey-pem tests/fixtures/keys/rsa/rsa-2048-pubkey.pem signed.xml
```

The binary covers sign/verify, template-preserving encrypt/decrypt, AES key generation, capability
queries, donor option syntax, and deterministic process statuses through the same policy and
provider pipelines as the library. A fat build accepts
`--xml-backend xmloxide|roxmltree|differential`; a thin build rejects unavailable backends.

With the optional `aws-lc-fips` feature, `--crypto aws-lc-fips` selects the FIPS-linked
engine; `--crypto rustcrypto` remains the default. Unsupported mechanisms fail explicitly,
not through another engine. See [cryptographic providers](docs/crypto-providers.md) for the
API, supported mechanisms, native build requirements, and FIPS deployment boundaries.

See the [CLI compatibility guide](docs/cli.md) for commands, formats, key lookup, diagnostics, and
interoperability boundaries.

## Interoperability

Interoperability evidence is deterministic and offline. The complete Phaos XMLDSig 3, XMLDSig 1.1,
and XMLDSig Second Edition corpora execute through public sign/verify APIs with exact valid,
invalid, and fail-closed classifications. Selected unmodified upstream XMLDSig, XML Encryption,
and key-management scenarios execute against the Rust `xmlsec1` binary without network access or
a system libxmlsec1 installation.

The generated [compatibility ledger](docs/compatibility-ledger.md) tracks the libxmlsec1 public
surface of its newest release and of upstream master, each difference between them reviewed,
and its operation behavior with source and test evidence.

The [local XAdES interoperability corpus](interop/xades/README.md) compares exact Reference
and SignedInfo bytes with native libxmlsec1 and checks independent EU DSS profile expectations.
Its synthetic fixtures and reproducible commands distinguish transform/XMLDSig interoperability,
XAdES property binding, expected-object coverage, and trust-validation limits. Baseline levels
are compared with EU DSS conclusions on fixtures issued by OpenSSL, libxml2 and xmlsec1, and
checked on signatures DSS itself produced. Signatures created by `xml-sec-xades` are validated by
EU DSS as XAdES-BASELINE-B in every packaging mode. The lifecycle is also run in both directions:
each implementation creates signatures the other augments to B-LTA and renews, every step validated
by the side that did not make it, with the remaining differences recorded and explained.
Signatures over the files of ASiC-S and ASiC-E containers are compared with libdigidocpp; the
[adapter's README](crates/xml-sec-xades/README.md#files-of-an-asic-container) shows how a caller
passes those files.

XAdES is opt-in. Depending on `xml-sec` alone does not pull in the adapter,
even with all core features enabled. Add `xml-sec-xades` for validation or
enable its `produce` feature for signing, augmentation and renewal. The adapter
declares the compatible core version. `xml-sec`, `xml-sec-xades` and
`xml-sec-xslt` are released together, at one version number.

## Safe-Rust XSLT

[`xml-sec-xslt`](crates/xml-sec-xslt) is an XML-security-neutral XSLT 1.0 compiler and runtime. It
owns stylesheet compilation, XPath/XSLT semantics, template execution, result-tree construction,
deterministic budgets, and XML/HTML/text serialization. Its `ExecutionEnvironment` makes resolver
access, XInclude processing, and operation time explicit. The default grants no XInclude or ambient
clock access; callers may supply a fixed clock for reproducible EXSLT date functions or explicitly
request host-clock compatibility.
Resolver authorization also gates cached documents and retained stylesheet dependencies, with
typed expiry/revocation failures that cannot be hidden by resource fallback.

An application that only transforms XML adds the engine with `cargo add xml-sec-xslt`. The package
is self-contained: it depends on registry crates alone and on no XML Security code, and CI builds
and tests it from the unpacked archive (see
[Standalone XSLT Engine](docs/ci-hardening.md#standalone-xslt-engine)).
The optional `xslt` feature of `xml-sec` depends on this crate and executes the XMLDSig XSLT
transform with it, so an application that uses both has one engine; see
[XML Digital Signatures](docs/xmldsig.md#xslt-transform).

## Specifications

| Specification | Status |
|---------------|--------|
| [Canonical XML 1.0](https://www.w3.org/TR/xml-c14n/) | Implemented; full-document and document-subset vectors |
| [Canonical XML 1.1](https://www.w3.org/TR/xml-c14n11/) | Implemented; `xml:id` and `xml:base` subset rules |
| [Exclusive C14N](https://www.w3.org/TR/xml-exc-c14n/) | Implemented; `InclusiveNamespaces PrefixList` support |
| [XMLDSig 1.0/1.1](https://www.w3.org/TR/xmldsig-core1/) | Core sign/verify pipelines; complete Merlin, Phaos 3, XMLDSig 1.1, and Second Edition corpora classified and executed |
| [XML Encryption](https://www.w3.org/TR/xmlenc-core1/) | Core AES-CBC/GCM, RSA-OAEP, and AES-KW pipelines implemented; broader conformance work continues |
| [XSLT 1.0](https://www.w3.org/TR/xslt-10/) | Safe-Rust engine implemented; the XMLDSig XSLT transform executes with the optional `xslt` feature |
| [ETSI EN 319 132-1](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf) (XAdES) | Baseline levels B-B to B-LTA validated through `xml-sec-xades`; B-B signatures and countersignatures created; B-T, B-LT and B-LTA augmentation, archive renewal and `RenewedDigestsV2` creation provided |
| [ETSI TS 101 903](https://www.etsi.org/deliver/etsi_ts/101900_101999/101903/01.04.02_60/ts_101903v010402p.pdf) (XAdES before EN 319 132) | V1.2.2 BES validated; C, X, XL and A created in the EN 319 132-1 Annex A names; B-B, its signature timestamp and validation values created in the V1.1.1, V1.2.2 and pre-EN vocabularies, and C, X, XL and A of a pre-EN signature in the TS 101 903 names |
| [ETSI TS 119 132-3](https://www.etsi.org/deliver/etsi_ts/119100_119199/11913203/01.01.01_60/ts_11913203v010101p.pdf) (XAdES-E-ERS) | A B-LT signature sealed with an RFC 6283 evidence record, and a parallel record added, each verified before it is published; a sealed signature takes no other unsigned property |
| [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) | Timestamp tokens checked inside XAdES validation; no client or TSA |

The project tracks stable Rust and supports Rust 1.92 or newer. Detailed contracts and limitations
live in the [XMLDSig guide](docs/xmldsig.md), [XML Encryption guide](docs/xmlenc.md), and
[CLI guide](docs/cli.md).

## Performance Measurements

The [benchmark dashboard](https://structured-world.github.io/xml-sec/) compares
XML signature and encryption CLI latency, CPU, RSS and heap allocations against
Bergshamra and libxmlsec1. Results use cross-verified inputs and matching operation
boundaries, not algorithm-only claims. See the [benchmark guide](docs/benchmarks.md)
for reproducible runs, coverage and measurement limitations.

## License

Apache-2.0

## Funding

[Donate to Structured World](https://sw.foundation/donate?repo=structured-world%2Fxml-sec)
to support open source development.
