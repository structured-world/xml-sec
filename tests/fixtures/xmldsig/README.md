# XMLDSig Donor Fixtures

This directory contains the XMLDSig test documents used by integration tests.
They are checked into the repository so CI never depends on a local donor clone.
The compatibility oracle is an installed `xmlsec1` of version 1.3.13 or newer,
which the tests take from `XMLSEC1_BIN`. `xml-sec-tools install-xmlsec1` builds
the newest upstream release by default; `XMLSEC1_REVISION` selects `release`,
`master` or a full commit ID instead. It records the source commit it built and
verifies it and the live `xmlsec1 --version` output before reusing a cached
installation.

## Importing Vectors

The source corpus is vendored under `donors/xmlsec/tests/` in development
checkouts. Import a selected upstream file with the repository helper:

```sh
cargo run -p xml-sec-tools -- donor-fixtures \
  xmldsig/xmldsig11-interop-2012/signature-enveloping-p256_sha256.xml
```

The helper preserves the path beneath `tests/fixtures/xmldsig/` and uses a
fixed mode. Do not copy test vectors with ad-hoc shell commands: that makes
fixture provenance and CI coverage difficult to audit.

## Fixture Families

### `aleksey-xmldsig-01`

Core xmlsec1-generated XMLDSig vectors used by the signing and verification
pipeline tests. They cover RSA SHA-1/SHA-256/SHA-384/SHA-512, ECDSA P-256 and
P-384, an ECDSA signature in libxmlsec1's ASN.1 DER framing, SHA-256/SHA-512
X.509 digest selectors, X.509 KeyInfo, and template signing. The EdDSA, ML-DSA and SLH-DSA signatures and templates, with and
without a `SignatureContext`, back the C library's differential program
(`crates/xml-sec-xmlsec1/tests/c/signing.c`).

### `merlin-xmldsig-twenty-three`

W3C/Merlin basic signature vectors. DSA-SHA1 and HMAC-SHA1 are supported for
legacy verification, including XMLDSig's permitted HMAC truncation. Unsupported
DSA and HMAC variants remain fail-closed.

### `xmldsig11-interop-2012`

XMLDSig 1.1 interoperability corpus. The test suite verifies the implemented
algorithms and key sources through both verification documents and signing
templates; unsupported RFC 4050 coordinate-form EC keys remain fail-closed.

Coverage includes SHA-224 digests, DSA-SHA256, RSA-SHA224, HMAC-SHA1/224/256/384/512,
ECDSA SHA-1/224/256/384/512 over P-256/P-384/P-521, `ECKeyValue`,
`DEREncodedKeyValue`, `X509Digest`, and bounded recursive `KeyInfoReference`.
Legacy SHA-1 vectors use explicit compatibility policies; secure defaults stay
deny-by-default. The checked-in encrypted DSA PKCS#8 key and all 19 templates
exercise signing as well as verification.

### `xmldsig2ed-tests`

XMLDSig Second Edition errata vectors. They exercise HMAC-SHA1, external URI
references, XPath transforms, Canonical XML 1.1, and the comment-preservation
difference between short-name and scheme-based XPointers. All nine signed XML
documents, all three generation templates, and the detached C14N input are
checked in. Seven signatures execute successfully through every compiled XML
backend; the two XSLT-dependent signatures assert the exact unsupported
transform URI until the separate XSLT engine is available.

`defCan-1.tmpl` is signed end to end with caller-owned detached bytes. Signing
materializes the node-set conversion as an explicit Exclusive C14N `Transform`,
signs exactly as a template stating it, and verifies the result; the vector's
C14N 1.1 digest is reproduced by the verification corpus. Negative tests
cover payload tampering, URI-policy denial, absent request bytes, aggregate
resource exhaustion, and atomic failure of reusable owned documents.

### `merlin-xpath-filter2`

W3C/Merlin XPath Filter 2.0 subset input used for byte-exact canonicalization.
The fixture is derived from the upstream sign-spec vector and exercises ordered
intersect/subtract/union processing before inclusive C14N. Reciprocal xmlsec1
tests separately cover signing and verification interoperability.

### `phaos-xmldsig-three`

Complete Phaos XMLDSig 3 interoperability corpus: all 28 signed documents plus
their keys, certificates, CRL, detached payloads, stylesheet inputs, and the
offline RFC 3161 resource. `tests/phaos_interop.rs` requires exact set equality
between the fixture directory and its case manifest, then executes every case
through `VerifyContext`; additions and removals cannot become implicit skips.

Supported RSA, DSA, HMAC-SHA1, Base64, XPath, Manifest, detached-resource, and
X.509 selection paths verify to their exact public result. Invalid vectors
assert the first stable typed failure. The XSLT Manifest fixture has a valid
top-level signature and an independently invalid Manifest reference, so callers
must inspect `VerifyResult::manifest_references` before accepting Manifest-backed
data. HMAC-MD5 and MD5-signed certificate paths remain explicit fail-closed
classifications until those capabilities are implemented; corpus accounting
therefore does not imply blanket algorithm support.

The historical `-40-` filenames contain 80-bit HMAC values. Executable donor
artifacts are kept byte-for-byte rather than renamed, and the case configuration
follows the encoded `HMACOutputLength`; the importer corrects only the matching
unit error in the upstream README. The upstream corpus also lacks a separately
named expired-certificate signature, so expiry coverage uses the original Phaos
leaf and CA at a fixed modern verification time without modifying donor data.

### `dcc`

A PTB Digital Calibration Certificate (DCC 3.3.0, namespace `https://ptb.de/dcc`)
written for this repository, not imported from a donor. `calibration-certificate.xml`
is the unsigned certificate; `signed-calibration-certificate.xml` is the same
certificate signed by xmlsec1 in the form of the PTB DCC wiki (inclusive C14N,
`URI=""` with the enveloped-signature transform, RSA-SHA256) with the
`rsa/rsa-2048` key and certificate, and backs the guide in
`docs/examples/dcc-signature-verification.md`. Both validate against the DCC
schema PTB publishes: `cargo run -p xml-sec-tools -- dcc-schema` checks them,
without network access, against the copy of that schema and its imports in
`dcc-schema/`. `SOURCES` there names the URL each file was read from; the
files are PTB's (LGPL-3.0, the DCC and D-SI schemas) and the W3C XML Signature
schema PTB serves, with only their `schemaLocation` values pointed at the local
copies. CI reads only this copy and never contacts PTB, whose server
intermittently refuses connections from CI runners. `dcc-schema --check`, run
by hand, fails when PTB publishes something else than the copy, and
`dcc-schema --update` replaces the copy with what PTB publishes now; the
corpus then follows it in the same change.

`tests/dcc_signature_corpus.rs` signs the certificate with this library and
with xmlsec1, with RSA-SHA1/SHA-1 as in the wiki example and with RSA-SHA256,
and verifies every result with both, under a PKI it generates for a fixed
verification time. The schema gives `administrativeData` and
`measurementResults` no ID, so narrower references and the signature-wrapping
case use the IDs it does declare, on `measurementResult`; the wrapped copy sits
in `dcc:comment`, whose content the schema admits unvalidated.

## Test Contract

### Modern key fixtures

`keys/eddsa`, `keys/ml-dsa`, and `keys/slh-dsa` preserve the complete donor key
directories from the pinned snapshot. They include plaintext and protected
PKCS#8, public keys, certificates, and PKCS#12 containers. The modern-algorithm
integration tests compare imported PQ private-key identities against the
certificate SPKIs and run signing/verification with explicit experimental
policy permission. The donor PQ certificates have RSA issuer signatures;
they must not be mistaken for independently generated PQ-signed certificates.
PKIX provider tests separately exercise the mandated empty signature context,
changed signed bytes, and truncated signatures. Container tests cover plain
PEM/DER, encrypted PKCS#8 PEM/DER, and standard/Windows PKCS#12 for both EdDSA
key sizes and every imported PQ parameter set. Wrong passwords must fail
without installing partial private or public keys.

Merlin `.tmpl` files are byte-preserved donor templates whose relative URIs are
interpreted from the upstream xmlsec runner working directory. Their paths are
not rewritten to the repository fixture layout. The corresponding signed `.xml`
files contain the materialized URI identities exercised by `VerifyContext` and
the caller-provided resource map. This distinction is part of fixture provenance,
not a missing local file reference.

Positive fixtures must be validated end-to-end through `VerifyContext`; a
successful XML parse alone is never sufficient. Negative fixtures must assert
the specific processing or validation boundary that rejects them where the
contract is stable.

`DsigStatus::Invalid` means cryptographic processing completed but validation
failed. `DsigError` means the document could not be safely processed, for
example because XML structure, KeyInfo metadata, URI policy, or an algorithm is
unsupported. Both outcomes are fail-closed; tests must not collapse them into a
single generic success condition.

## Adding a Fixture

1. Identify the upstream file and the XMLDSig feature it covers.
2. Import it with `cargo run -p xml-sec-tools -- donor-fixtures PATH`.
3. Add a positive assertion or an explicit fail-closed classification.
4. Run the focused `cargo nextest run` target and the full suite against both XML backends.
5. Update this document when the supported set changes.

Do not weaken an expected failure merely because a donor document uses a
legacy algorithm. Any compatibility expansion requires an explicit public API
decision, tests for both valid and invalid inputs, and review of its security
policy impact.
