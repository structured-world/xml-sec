# XML Digital Signatures

## Migrating from 0.1.10

`SignatureAlgorithm::EcdsaP256Sha256` and `EcdsaP384Sha384` are now
`EcdsaSha256` and `EcdsaSha384`, because the signature URI selects a digest while
the key selects P-256, P-384, or P-521. The enum also covers DSA, HMAC, RSA,
and ECDSA SHA-1/SHA-224/SHA-256/SHA-384/SHA-512 methods implemented by the
`XMLDSig` 1.1 interop pipeline. `SignedInfo` reports optional HMAC truncation through
`hmac_output_length_bits`. Both public types are non-exhaustive; consumers should
use wildcard match arms and obtain `SignedInfo` through the parser.

The `xmldsig` feature provides the verification pipeline, and `xmldsig-sign` adds the signing
pipeline, for same-document XML signatures and detached references whose payloads the caller
supplies. It supports inclusive and
exclusive canonicalization, enveloped signatures,
Base64, `XPath` 1.0, and `XPath` Filter 2.0 transforms, XSLT transforms with the optional `xslt`
feature, RSA PKCS#1 v1.5, RSA-PSS, DSA,
ECDSA with P-256/P-384/P-521 keys, HMAC truncation, embedded X.509 certificates,
and configured key resolution.

The complete Phaos `XMLDSig` 3, 2012 `XMLDSig` 1.1, and `XMLDSig` Second Edition
corpora are checked in for
deterministic offline interoperability testing. Every signature document is executed through the
public verification API and must be classified exactly once. Supported vectors
must verify, invalid vectors must return their exact failure class, and vectors
that depend on an unavailable capability such as HMAC-MD5, or XSLT in a build without the `xslt`
feature, must fail at an explicit typed boundary rather than being skipped.

## Experimental Recipient Encapsulation

`experimental-pq` supports an ML-KEM `EncryptedKey` inside signature `KeyInfo`,
whose shared secret is the HMAC key, as upstream libxmlsec1 does; its
`EncryptionMethod` carries the ML-KEM identifier of
draft-eastlake-rfc9231bis-xmlsec-uris section 3.6.9. It is an extension, not a
W3C signature algorithm. Use `SignContext::new_encapsulation(&recipient_public)`
with an HMAC builder/template and an explicitly permitting `SigningPolicy`.
The context fills the KEM ciphertext before canonicalization and reference
digests, then consumes the resulting 256-bit secret as the HMAC key.
Verification uses `VerifyContext::decapsulation_key(&recipient_private)` and
the same explicit algorithm permission. Supplying an ordinary HMAC key cannot
bypass the mechanism, and conflicting recipient parameter sets are rejected.

Signing and CLI preflight resolve same-document mechanisms reached through
`KeyInfoReference`, retaining the original ciphertext element for atomic mutation.
External KEM signing targets are not mutable caller documents and are rejected.
This preflight also inspects policy-permitted external `KeyInfo` references when
an ordinary signing key is supplied, so it cannot silently preserve a KEM
instruction. External XML parsing shares the operation budget; unrelated key
hints do not require decoding their key material.
Verification also resolves mechanisms reached through `KeyInfoReference`, using
the same source/URI policy, depth, cycle and shared parsing limits as other key
metadata. Multiple mechanisms in the resolved graph are rejected as ambiguous.
Ordinary explicit signing keys (including HMAC) and pinned verification keys ignore
unused key lookup hints, including malformed or unresolved hints. Bounded mechanism
discovery follows local and policy-permitted external references without decoding
unrelated key material.
The public `inspect_pinned_verification_key_info` preflight follows these references
too. Its original-document metadata return type cannot retain external DOM handles:
an external mechanism produces an explicit context error, never an absent-mechanism
result. Core verification with a decapsulation key supports external mechanisms.
An explicitly supplied KEM decapsulation key likewise ignores unrelated key candidates:
verification collects and validates the mechanism graph without importing lookup hints.
This does not relax mechanism syntax, algorithm permission, reference policy, cycle,
depth, ambiguity, or aggregate-work checks.
An actual mechanism, direct or referenced, is an operation instruction and cannot
be ignored by an ordinary signer or pinned verifier. Signing checks the projected XML size and
reserves raw ciphertext, encoded ciphertext, and the HMAC secret copy before
calling the encapsulation primitive.

**KEM/HMAC does not authenticate the sender:** anyone holding the public key
can create a new valid message. This path requires explicit
`VerificationTrustMode::CryptographicOnly` and returns
`KeyTrustEvidence::NotEstablished`; a trusted-key requirement fails before
decapsulation. Only `key_establishment.kem_signature_trust =
KemSignatureTrust::AcceptRecipientKey`, which the `XmlSecCompatible` profile
sets as libxmlsec1 behaves, lets the recipient key stand for the trusted key;
the result is still `NotEstablished`. Use a genuine digital signature when
sender identity matters.

A caller that recovers or encapsulates the HMAC key itself, as the C library's
`KeyInfo` processing does, passes it with `VerifyContext::key` or
`SignContext::new` and names its mechanism with `established_encapsulation`
(parameter set and ciphertext). The core takes that key only when the
signature's `KeyInfo` carries exactly that mechanism, under the same
permission, HMAC and trust checks as its own decapsulation or encapsulation.

## Examples

`examples/sign.rs` builds an enveloped RSA-SHA256 signature with an embedded X.509
certificate. `examples/verify.rs` verifies that document through `DefaultKeyResolver`:

```sh
cargo run --example sign > signed.xml
cargo run --example verify -- signed.xml
```

The signing and verification contexts share the same reference-transform implementation.
Both pipelines compile a deterministic operation graph before provider success or
document mutation can be reported. The graph orders parsing, key and URI resolution,
mutable-reference dependencies, transforms, digests, signature crypto, evidence, and
the final mutation gate. One operation context owns the immutable policy snapshot,
stable document generation, resolver and transform-cache state, cumulative budgets,
authenticated node identities, and first-failure evidence. Nested helpers and reparses
therefore cannot reset accounting or use identities captured from another generation.
Every executable graph node checks its dependencies before entering the closure that
performs parsing, resolution, canonicalization, or provider work. Nodes bound to a
document or caller-owned external resource additionally require a freshly observed
node identity or content fingerprint; the generic execution entry point rejects them.
`XPath` document-identity caching is operation-owned but chain-scoped, so cache entries
are reused within one live transform chain and invalidated before another chain or
after an internal reparse. Controlled mutations verify the expected document
generation before commit and advance that expectation by exactly one generation
inside the operation context. That context is also the sole owner of the authenticated
node set used to admit Manifest discovery.
Authenticated Manifest structure is deliberately compiled as a second phase of the
same graph only after `SignatureValue` succeeds; malformed or expensive unauthenticated
Manifest content is never parsed speculatively. Manifest dependency cycles are rejected
before their digest execution, while signing analyzes concrete mutable `DigestValue`
and `SignatureValue` targets and rejects cycles before changing the caller's document.

`SigningPolicy::manifest_processing` controls direct `<Object>/<Manifest>`
reference generation. Processing fills Manifest digests before `SignedInfo` so a
`SignedInfo` reference to the Manifest authenticates the final values; Manifest
and `SignedInfo` references share transform work and the aggregate reference
ceiling. Nested Manifest dependencies are filled from leaves to dependants so
every digest observes finalized content; cycles are rejected before mutation.
Dependency analysis uses the effective XPath/XPath Filter 2.0 node-set, so a
self-reference that excludes its mutable `DigestValue` is not misclassified as
a cycle.
The default core policy leaves application-defined Manifest values
untouched, while the `xmlsec1` compatibility CLI enables processing unless
`--ignore-manifests` is present.
[`XPathHereSemantics::Specification`] follows the `XMLDSig` `<XPath>` contract; callers
interoperating with legacy libxmlsec1 `here()` behavior can explicitly select
[`XPathHereSemantics::XmlSecLegacy`] on both contexts.

`SigningPolicy::transforms` applies to every canonicalization algorithm the signing pipeline
executes. Verification follows `XMLDSig`'s implicit C14N 1.0 coercion for a Reference chain ending
as a node set. Signature generation follows the `XMLDSig` 1.1 section 3.1.1 recommendation instead:
before digest planning it materializes Exclusive C14N as an explicit `Transform` wherever the
generated chain still produces a node set, which libxmlsec1, .NET and Java verifiers all accept and
which keeps a signed subset independent of its ancestors' namespaces and `xml:*` attributes. The
mutation is operation-gated, policy-checked, bounded, and included in the canonicalized
`<SignedInfo>` rather than being an invisible signing option. Every named profile selects it, the
`XmlSecCompatible` one included. A signing policy whose `transforms.generated_canonicalization` is
[`GeneratedCanonicalization::Implicit`](crate::policy::GeneratedCanonicalization::Implicit) writes
nothing and digests the node set with C14N 1.0, as libxmlsec1 signs a template; the libxmlsec1 C
library and the `xmlsec1` command select it, so donor templates sign to the donor's documents. The declared
canonicalization method for `<SignedInfo>` is governed by the same policy. Reference output and
`<SignedInfo>` serialization consume one bounded canonicalization budget, so policy rejection
occurs during rendering rather than after an oversized buffer has already been allocated.
The same immutable policy controls the retained owned document and every committed signing
generation, including source validation in `sign_with_builder`, digest filling, `SignedInfo`
parsing, signature filling, and optional `KeyInfo` filling. An internal-DTD opt-in and XML node
ceiling therefore cannot be lost between stages. `SignContext::sign_document` and
`sign_document_with_builder` reuse an `XmlDocument`; string APIs are adapters over that boundary.
A caller that parsed an input to inspect it (through `DocumentView::document`) hands that
document over instead of parsing it again: `sign_template_document` signs a template in place and
returns the XML, and `VerifyContext::verify_parsed` verifies a signed input. Both charge the
document's parser work to the operation, so `max_xml_parse_work_bytes` stays cumulative across
the caller's parse and the operation, as with the string entry points.
External callers that need non-default XML input rules construct that retained document with
`XmlDocument::parse_with_policy(xml, &signing_or_verification_policy)`, so parsing and the later
operation share one immutable policy snapshot rather than independent DTD or resource settings.
Owned entry points revalidate the document's parse provenance, so a document that required the
internal-DTD opt-in cannot cross into a stricter signing or verification context. Builder signing
stages template append, optional `KeyInfo`, every `DigestValue`, and `SignatureValue` in a private
document. A successful operation commits the complete result as one generation; any policy,
provider, key, transform, or serialization failure leaves the caller's XML and generation
unchanged. Every staged mutation checks the active projected node count before commit.
`XmlDocument::transaction` extends the same guarantee to a caller's sequence of mutations and
signings: its commits publish as one generation or not at all, also when the closure unwinds, and
nested transactions roll back only their own commits.
`SignatureBuilder::add_object` places `<Object>` elements (`XMLDSig` 1.1 §4.5) after `KeyInfo`,
with escaped text or one `ObjectElement`: an element that parses on its own under the signing
policy and declares every prefix it uses, so it cannot close the enclosing `Object`. An element
containing names in no namespace gains `xmlns=""`, keeping those names out of whatever default
namespace is in scope where the signature is placed. `signature_value_id` gives `SignatureValue`
the Id a countersignature references.
Custom `KeyInfoWriter` output is treated as a separate untrusted XML input: its
byte ceiling is enforced before namespace wrapping or parsing, and its merged nodes remain under
the same operation ceiling as the rest of the signature.
Built-in writers emit `RSAKeyValue`/`DSAKeyValue`/`ECKeyValue`, `DEREncodedKeyValue`, embedded
X.509 certificate chains, or `X509Digest` selectors. Cryptographic writer work,
including the certificate digest used by `X509Digest`, runs through the same
operation provider as reference digests and signature generation. RSA, DSA, P-256, P-384, and
P-521 signing keys accept plain or password-encrypted PKCS#8 PEM and DER. The ECDSA signing-key
types also accept traditional SEC1 PEM and DER, which the CLI exposes through its generic
private-key options. DSA signatures emit
`XMLDSig`'s fixed-width `r || s` value;
DSA-SHA1 requires a 160-bit `q`, while DSA-SHA256 requires a 256-bit `q`, so a
key whose component width cannot be represented by the selected wire format is
rejected before signing.
DSA imports inspect borrowed PKCS#8 integers before allocating large-number
storage, including the optional RFC 5958 public component. When that component
is present it must agree with the public key derived from the private exponent;
otherwise import fails. Plain and password-encrypted PEM/DER use the same decoder,
also used for key-manager identity matching. Reciprocal xmlsec1 1.3.14 tests cover
1024/160, 2048/256 and 3072/256 keys, raw signature widths, embedded `DSAKeyValue`,
tampering, and explicit legacy-policy refusal.
Unencrypted DSA PEM imports distinguish malformed PEM (`InvalidKeyPem`), an
unexpected block label (`InvalidKeyFormat`), and invalid decoded PKCS#8 DER
(`InvalidKeyDer`). Non-whitespace trailing data is rejected at the PEM layer;
the private-key buffer passed to the DER decoder is zeroized on drop.
P-521 signing and verification use the same key-selected ECDSA framing contract
as P-256 and P-384.
Recursive `KeyInfoReference` materialization shares one candidate-work budget
across the complete reference graph. Each dereference and terminal source is
charged before expansion, so a shallow fan-out DAG cannot allocate an
exponential flattened source list while remaining below the depth limit.
Cycle identities include the owning document or stable external-resource URI:
equal fragment names in distinct documents remain independent, while reparsing
an external resource cannot hide a cycle that returns to that resource.
`IdAttributeRegistration` supplies immutable request context for non-standard ID attributes.
`SignContext::id_attributes` and `VerifyContext::id_attributes` apply the same global or
element-scoped registrations to operation start-node selection, every same-document Reference,
and `XPath` `id()` in ordinary and Filter 2.0 transforms.
`scoped_any_namespace` matches one element local name across namespaces, while `scoped` matches
one exact expanded name and uses `None` for no namespace. The registration is not stored in policy
and never comes from document content.
`with_attribute_namespace(Some("urn:trusted"))` restricts the registered attribute to an exact
namespace URI; `None` restricts it to unqualified attributes. Without this restriction, attribute
local names match across namespaces, preserving the CLI `--id-attr` contract. Registrations add
to the built-in `ID`/`Id`/`id` spellings, `xml:id`, and internal-DTD ID declarations; they do not
remove these defaults. `xml:id` and DTD ID values are normalized in the shared semantic DOM,
so borrowed and retained-document resolution, `XPath`, and canonicalization see the same value.
`Attribute::xml_id_error()` exposes non-fatal invalid-NCName and non-ID-declaration diagnostics.
As required by [xml:id 1.0 sections 4 and 6](https://www.w3.org/TR/2005/REC-xml-id-20050909/#processing),
ID assignment is preserved even when a diagnostic is present; callers can inspect it before
relying on such an attribute. Duplicate values on different elements remain ambiguous.
`SignContext::sign_template` selects the last descendant `Signature` template by default, preserving
append-then-sign workflows when a document already contains signatures. Process compatibility
boundaries that use donor document-order lookup can explicitly select
`SignatureTemplateSelection::FirstDescendant`; `start_node_id` scopes that selection to one subtree.
`VerifyContext` instead requires one unique document-level `Signature` by default and rejects
documents containing multiple candidates. Callers that intentionally consume multi-signature
documents can use `verify_all()` / `verify_request()` for complete bounded outcomes, or explicitly
choose `first_document_signature()` / scope lookup with `start_node_id()` for single-signature work.
`SigningPolicy::rsa_keys` validates normalized modulus width and public exponent before provider
dispatch. The default accepts 2048-8192-bit RSA keys for new signatures; compatibility callers can
raise or lower the minimum explicitly, while the 8192-bit implementation ceiling cannot be relaxed.

## Verification Requests and Evidence

`VerifyContext::verify_all(&document)` processes every `Signature` in document order and returns
`VerifyEvidence`. `Ok` means that the operation produced a report, not that the document passed:
inspect `accepted(&document)?` for generation-bound request acceptance. `all_valid()` reports only
the historical mathematical outcome, not authorization of the current document.
Malformed signatures and pipeline failures remain individual
`SignatureEvidence` results; an empty document never passes. `ResourcePolicy::max_signatures`
bounds discovery, report allocation, and signature work (default and absolute ceiling: 64).

For application authorization, pass `VerificationRequest` to `verify_request`. Request data is
borrowed: expected element identities, explicitly authorized keys for selected signatures,
caller-owned external bytes, signature cardinality, and an opaque correlation value. It cannot
relax the compiled security policy. The default requires all signatures to pass; `AtLeast(n)`
explicitly tolerates other failures, while `Exactly(n)` requires exactly `n` signatures, all valid.
Zero cardinality, duplicate targets, ambiguous key mappings, and foreign/stale identities are
rejected before key or digest work. External bytes cannot be supplied simultaneously in the
context and the request. Inside `XmlDocument::transaction`, `XmlDocument::carry` maps an element
of the generation the transaction started from into the current one, when the commits left it in
place, so an operation that mutates and then verifies its result keeps the caller's targets and
keys bound to the same elements.

```rust
use xml_sec::XmlDocument;
use xml_sec::xmldsig::{
    CallerTrustedSignatureKey, VerificationRequest, VerifyContext, VerifyingKey,
};

fn verify_expected(xml: &str, key: &dyn VerifyingKey) -> Result<bool, Box<dyn std::error::Error>> {
    let document = XmlDocument::parse(xml.to_owned())?;
    let context = VerifyContext::new();
    let signatures = context.signature_identities(&document)?;
    if signatures.len() != 1 {
        return Ok(false);
    }
    let target = document.with_view(|view| view.node_for_id("payload", &[]))
        .ok_or("missing or ambiguous payload ID")?;
    let keys = [CallerTrustedSignatureKey { signature: signatures[0], key }];
    let targets = [target];
    let request = VerificationRequest {
        expected_targets: &targets,
        trusted_keys: &keys,
        ..VerificationRequest::default()
    };
    Ok(context.verify_request(&document, &request)?.accepted(&document)?)
}
```

An element without an ID, such as a ring of a PTB Digital Calibration Certificate, is located by
walking `view.document()` and named by `view.identity_of(node)`, which refuses a node of another
document; [the DCC guide](examples/dcc-signature-verification.md) shows a complete request.

`signature_identities` is bounded discovery, not authentication; it does no cryptographic work.
Reports bind the processed Signature and Reference elements to the retained document generation.
`accepted` and `covers_element` reject foreign documents and every later document mutation.
Same-document references record the resolved target identity; external references record a SHA-256
fingerprint of resolved bytes before transforms, including XML Base resolution. The lexical URI
is diagnostic only. Reference digest status and typed key-trust evidence remain separate from
signature validity.

`covers_element` proves expanded element-content coverage only under a valid, authorized signature
(`CallerTrusted` or `ValidatedX509`). A matching digest under an invalid signature or an untrusted
embedded key is insufficient. Authenticated Manifest references contribute only when processing is
enabled and their own digests pass. Coverage excludes comments and the owning enveloped Signature;
it is not original-byte equality. Arbitrary `XPath` projections and binary transforms remain
indeterminate rather than claiming complete original-subtree coverage, as required by
[XMLDSig 1.1 §8.1.1](https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-Signed).
Any document mutation invalidates earlier coverage proofs. Same-name siblings cannot satisfy an
identity-based expected-target requirement.

Batch verification retains one parsed document and shares transform, `XPath`, external-resource,
key-materialization, and canonicalization accounting across signatures. Authentication graphs remain
signature-local, so one signature cannot authorize another signature's Manifest. X.509 validation
captures one operation time for every candidate path and signature.

## Verification Order and Reference Results

Verification follows
[W3C XML Signature Best Practices BP1](https://www.w3.org/TR/xmldsig-bestpractices/#bp-authenticate-signature-first):
the key is resolved and its trust established, `SignedInfo` is canonicalized and `SignatureValue`
is verified, and only then are References dereferenced and transformed.
[XMLDSig 1.1 §3.2](https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-CoreValidation)
keeps reference and signature validation independent, so a document that passes both gets the same
result in either order.

- No key, or a `SignatureValue` that does not verify: `status` names that failure and every
  `signed_info_references` entry is `DsigStatus::NotProcessed`, bound to its `Reference` element.
  No URI is dereferenced and no transform runs.
- A verified signature: every `Reference` gets its own result, without stopping at the first
  failure. `ReferenceDigestMismatch`, `ReferenceProcessingFailure` (dereference or transform,
  including malformed or undecodable XML content),
  `ReferencePolicyViolation` and `ReferenceUnavailable` (an external URI whose bytes the caller has
  not supplied) are distinct. `status` is `Valid` only when every `Reference` passes; otherwise it is
  the first failing `Reference` in document order. Manifests are processed only after that.
- Exhausted operation budgets, refused shared execution, provider failures and XSLT failures end
  the whole operation with an error instead of a per-`Reference` result.

When both a `Reference` and the signature are bad, libxmlsec1 reports the `Reference` and xml-sec
reports the signature; the document is rejected either way.

## Documents Read in One Pass

`VerifyContext::verify_streamed` and `SignContext::sign_streamed` process a document without
building its tree, so the memory they need does not grow with the document. The application selects
this mode by the call; the library never changes from one mode to the other. The result is the one
`verify` and `sign_with_builder` give.

- The XML backend has to be `XmlBackend::Xmloxide`, the document UTF-8 or UTF-16 and free of a
  document type declaration.
- A `Reference` selects the document, an element by ID, or a supplied external resource. Its
  transforms are the enveloped signature, Canonical XML 1.0 and 1.1, Exclusive Canonical XML and
  Base64.
- `XPath`, `XPath` Filter 2.0, XSLT, Manifests the policy asks to process and `KeyInfo` that refers to
  other parts of the document need the tree. They are refused with the reason, a `NotStreamable`.

A signature value is authenticated before any content is digested. When the signature follows what it
signs, as an enveloped one usually does, the content is held until then, up to
`max_streamed_prefix_bytes` (16 MiB by default, 256 MiB at most). A longer document is refused,
unless the caller supplies `StreamedInput::Rereadable` and the policy sets
`xml.streaming_source_replay` to `AllowOnce`: the source is then read a second time, and has to
have the same bytes. A signature that precedes its content needs neither.

`StreamedVerification::references` names for each `Reference` the element it covers, by its path and
its bytes in the document, and `document_digest` binds the result to the bytes that were read. A
verified signature says nothing about the parts of the document outside these elements.

`StreamedOutput` says what becomes of a signed document. `Observed` writes nothing before the
signature exists, so the document has to fit in the same limit. `Staged` writes a private draft while
the document is read, which the application discards when the operation fails. `Edit` writes nothing
and returns the bytes to replace. The example of
[`sign_streamed`](https://docs.rs/xml-sec/latest/xml_sec/xmldsig/struct.SignContext.html#method.sign_streamed)
signs a document this way; encrypted documents are described in [XML Encryption](xmlenc.md#documents-read-in-one-pass).

## Detached Payloads

Resident bytes in `external_resources` are limited by `max_external_resource_bytes` and
`max_external_resource_total_bytes`. A payload too large to hold, or one the caller paired by
digest rather than by file name, is completed after verification instead, inside the same
`with_verified_request` session: its provider, policy and remaining budgets decide the result, and
the library performs no I/O.

`pending_detached` lists the `ReferenceUnavailable` References of authenticated signatures whose
chain consumes octets: no transforms (`DetachedChain::Octets`) or a single Base64 transform
(`DetachedChain::Base64`), and whose URI has no fragment selecting inside the resource (that
selection needs the resource parsed, so it stays resident). Each entry gives the URI resolved
against its XML Base and the declared
`DigestMethod`; choosing the payload is the caller's decision. A chain that needs XML keeps the
resident path and its ceilings.

- `detached_payload` opens one stream for every pending Reference the caller pairs with a payload.
  `update` takes chunks in order; one pass digests them for every listed Reference, sharing a state
  between equal digest methods, decodes a Base64 chain on the fly with the resident transform's
  rules (RFC 2045 §6.8 alphabet, `STANDARD` padding) and computes the SHA-256
  `external_resource_fingerprint`. `finish` records each Reference's own result with
  `ExternalPayload::Streamed`. A refusal (limit, work, provider) is sticky: the payload yields no
  result and its References stay unavailable.
- `attest_detached` completes a Reference without transforms with a digest the caller computed over
  the payload it paired. `VerificationPolicy::detached_digest_attestation` must be `Accepted`
  (default `Forbidden`); the result records `ExternalPayload::Attested` and no fingerprint, and
  hash-use inspection does not report it as a computed digest, so a report never presents it as
  bytes this library hashed.
- Streamed bytes are bounded by `max_detached_payload_bytes` per payload and
  `max_detached_payload_total_bytes` per session. Streaming retains no input, so these bound hashing
  work, not memory. What a stream holds (its pending Reference targets, their expected digests, its
  digest states, the computed digests and results) is charged to the session's `Work` before it
  grows and released when the stream is finished or dropped. Without the capacity the step fails with
  the resource refusal before it grows (`detached_payload` before the provider begins any digest
  state), the stream records no result, and results completed earlier stay. A Base64 chain also
  spends the operation's
  `max_base64_transform_input_bytes` and `max_base64_transform_output_bytes`, like a resident Base64
  transform; exceeding them refuses the payload, as it ends resident processing.

`DetachedCompletion::Complete` gives every Reference its own result. `DetachedCompletion::FailFast`
requests no payload for a signature whose core validation already failed and, after the first
failed detached Reference, leaves every remaining pending one `DsigStatus::NotProcessed`. When the
last `SignedInfo` Reference passes, core validation succeeds and the authenticated Manifests are
processed as during verification; the request's acceptance is recomputed after each completion.
`store_pre_digest` does not retain streamed bytes.

```rust
# #[cfg(feature = "xmldsig-sign")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use std::collections::BTreeMap;
use std::sync::Arc;
use structured_asn1::memory::{Memory, MemoryAccount};
use xml_sec::XmlDocument;
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::{SigningPolicy, VerificationPolicy};
use xml_sec::xmldsig::{
    DetachedCompletion, DigestAlgorithm, DsigStatus, ExternalPayload, HmacSigningKey,
    HmacVerificationKey, ReferenceBuilder, SignContext, SignatureAlgorithm, SignatureBuilder,
    UriTypeSet, VerificationRequest, VerifyContext, with_verified_request,
};

let secret = vec![0x5a; 32];
let payload = b"a large file, read in chunks".repeat(1000);
let mut signing = SigningPolicy::default();
signing.uris.references = UriTypeSet::ALL;
let signed = SignContext::new(&HmacSigningKey::new(secret.clone())?)
    .policy(signing)
    .external_resources(&BTreeMap::from([(
        "https://example.test/report.pdf".to_owned(),
        payload.clone(),
    )]))
    .sign_with_builder(
        "<root/>",
        &SignatureBuilder::new(
            C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
            SignatureAlgorithm::HmacSha256,
        )
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("https://example.test/report.pdf"),
        ),
    )?;

let document = XmlDocument::parse(signed.output)?;
let key = HmacVerificationKey::new(secret)?;
let mut policy = VerificationPolicy::default();
policy.uris.references = UriTypeSet::ALL;
let context = VerifyContext::new().policy(policy).key(&key);
let work = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 26)));
let evidence = with_verified_request(
    &document,
    &context,
    &VerificationRequest::default(),
    &work,
    |mut session| {
        let pending = session.pending_detached(DetachedCompletion::Complete)?;
        assert_eq!(pending[0].uri(), "https://example.test/report.pdf");
        let reference = pending[0].reference();
        let mut stream = session.detached_payload(&[reference], DetachedCompletion::Complete)?;
        for chunk in payload.chunks(8192) {
            stream.update(chunk)?;
        }
        stream.finish()?;
        Ok(session.into_evidence())
    },
)?;
let result = evidence.signatures()[0].result().as_ref().map_err(|error| error.to_string())?;
assert_eq!(result.status, DsigStatus::Valid);
assert_eq!(
    result.signed_info_references[0].external_payload,
    Some(ExternalPayload::Streamed)
);
assert!(evidence.accepted(&document)?);
# Ok(())
# }
# #[cfg(not(feature = "xmldsig-sign"))]
# fn main() {}
```

## Provider Dispatch

`SignContext::provider` selects both digest primitives and operation randomness. Built-in ECDSA
signing obtains its prehash from that provider, while built-in RSA signing routes its blinding
randomness through the provider rather than acquiring operating-system randomness behind the
boundary. Custom `SigningKey` implementations that hash or use randomness inside their primitive
must implement `SigningKey::sign_with_provider`; externally managed keys can use the default
implementation only when the provider has no primitive work to observe.

`VerifyContext::provider` covers every verification-time cryptographic operation, including
reference digests, document signatures, `X509Digest` selector evaluation, X.509 candidate-path
edges, complete certificate paths, and CRL authentication performed by `DefaultKeyResolver`.
Certificate authentication uses a separate typed algorithm contract because certificate encodings
and algorithm permissions are independent of `XMLDSig` `SignatureMethod`. Unsupported certificate
OIDs remain typed path errors rather than ordinary signature mismatches. Every certificate OID
represented by that contract reaches the selected provider; the built-in provider may reject a
capability such as ECDSA-SHA512 while a custom provider can implement it. For an
`id-RSASSA-PSS` issuer key, the built-in provider requires typed SPKI parameters and enforces their
hash, MGF, minimum salt, and trailer-field restrictions before verifying a certificate signature.
Custom resolvers that evaluate cryptographic key metadata should override
`KeyResolver::resolve_with_policy_and_provider`; source-only resolvers can retain the default hook.
Before document-signature provider dispatch, the facade calls
`VerifyingKey::validate_signature_value`. Built-in resolved keys enforce the exact RSA modulus or
EC curve width there, so a permissive custom provider cannot reinterpret malformed `XMLDSig` wire
framing. Custom opaque keys must override that hook when their accepted framing depends on key
metadata unavailable through the generic algorithm URI. Providers that implement policy-selected
framing must also override `validate_signature_value_with_policy` and `verify_with_policy`; their
defaults intentionally preserve the standard-only hooks.

## Verification Policy

ECDSA `SignatureValue` uses the `XMLDSig` fixed-width `r || s` representation by
default for both signing and verification. Set
`SigningPolicy::ecdsa_signature_value_encoding` or
`VerificationPolicy::ecdsa_signature_value_encoding` to
`EcdsaSignatureValueEncoding::XmlSecAsn1Der` only at a trusted compatibility
boundary. DER is never auto-detected. Same-document bare fragments use
`TransformPolicy::same_document_id_semantics`; the library default requires the
standards form. `SameDocumentIdSemantics::XmlSecBarename` models libxmlsec1's
default barename grammar backed by its single-quoted `xpointer(id(...))` wrapper,
while preserving the barename rule that excludes comments. In contrast,
`SameDocumentIdSemantics::XmlSecVisa3d` performs direct registered-ID lookup.
The native CLI selects the donor barename mode by default and the direct mode for
`--enable-visa3d-hack`. ID registrations remain request context and duplicate
IDs fail in every mode.
The standards mode reverses UTF-8 URI percent escaping before resolving a fragment. Explicit
`xpointer(/)` and single-literal `xpointer(id('...'))` expressions retain comments, while empty
URIs and bare fragments remove them. `XPointer` caret escaping (`^(`, `^)`, `^^`) is processed
before `XPath` literal matching. Compound `XPath` arguments, malformed escaping, and unbalanced
scheme parentheses are rejected. General `XPointer` expressions are not evaluated.

Verification separates signature correctness from key authorization.
`VerificationPolicy::key_trust.mode` defaults to `VerificationTrustMode::RequireTrustedKey`:
a `.key(...)` supplied by the caller, an explicitly authorized named inventory key,
an exact configured certificate pin, or a validated X.509 path is required before
signature-provider dispatch. Embedded keys and lookup certificates alone are candidates,
not authorization. Custom resolvers declare authorization through
`KeyResolver::resolve_for_verification`; the older discovery methods return candidates.

For mathematical interoperability checks only, explicitly select
`VerificationTrustMode::CryptographicOnly` in the immutable policy. A valid result in
that mode does **not** establish signer trust. `VerifyResult::key_trust` reports
`NotEstablished`, `CallerTrusted`, or `ValidatedX509` separately from signature status;
authorization evidence does not turn an invalid signature into a valid one.
Validated path evidence contains bounded SHA-256 certificate identities, the exact anchor,
the operation's single validation time, and whether CRL processing was enforced.
`TrustedPublicKey` cannot be constructed by merely parsing a certificate and is bound
to the trust policy that validated it. Resolvers re-evaluate trust for each operation;
updating an inventory does not reuse a previous operation's authorization.

For production verification, configure `KeyResolverConfig::lookup_certs` with untrusted
certificates that selector-only `X509Data` may address or use as path intermediates, and configure
`KeyResolverConfig::trusted_certs` only with explicit trust anchors. With chain validation
enabled, a selected lookup certificate may chain through other lookup certificates but must end at
a trusted anchor. A trusted certificate selected directly remains an anchor, while embedded
certificates provide key material and do not become trusted merely because they appear in
`<KeyInfo>`. Exact DER duplicates across configured pools are evaluated once; when the same
certificate is present in both pools, its explicit trusted classification is retained.
`ResourcePolicy::max_xml_document_bytes` rejects verification and signing inputs before DOM
parsing; the same immutable ceiling is rechecked after signing mutations that enlarge the XML.
The selected node, depth and namespace-binding ceilings are enforced before the node that would
exceed them is stored: an xmloxide parse of an input that contains no `<!DOCTYPE` text counts
them as it reads, while any other input, and every roxmltree or differential parse, passes one
strict lexical scan that checks them before the parser runs. They are rechecked on every staged copy,
adapter parse, and committed generation.
`ResourcePolicy::max_xml_parse_work_bytes` separately bounds cumulative parser work across the
whole operation. Initial parsing, generated-template validation, binary-to-node-set adapters,
staged copies, digest dependency levels, Manifest recursion, and committed generations all charge
the same monotonic allowance. Recursive internal-entity replacement traversal is charged before a
DOM parser runs; failed parses do not restore the allowance. The policy-aware
`XmlDocument` byte APIs charge source bytes before decoding, then charge normalized
XML parsing to the same allowance, independently of backend selection.
Configured chain depth and candidate-path limits are validated after resolver defaults compose with
the operation policy. Candidate-path accounting includes every generated partial path, and
self-issued rollover certificates continue toward a distinct same-name issuer when its signature
validates; neither condition can bypass the configured work bounds or trust anchor requirement.
An explicit verification time may come from either boundary; if both boundaries provide one, the
timestamps must be identical because silently preferring either clock would discard caller policy.
Path validation excludes self-issued rollover CAs from `pathLenConstraint`, applies supported RFC
5280 `NameConstraints` to every subordinate certificate, and rejects critical extensions whose
semantics are not implemented. Repeated extension OIDs are rejected certificate-wide before any
extension-specific interpretation. Issuing certificates must assert `BasicConstraints` `cA=true`
and, when `KeyUsage` is present, `keyCertSign`. RFC 5280 requires conforming issuers to encode CA
`BasicConstraints` as critical, but path validation retains OpenSSL/xmlsec1 compatibility with
historical non-critical encodings. Empty certificate subjects require exactly one critical, non-empty
`SubjectAlternativeName`, and malformed `GeneralName` entries fail path validation regardless of whether
the subject is empty. Invalid DNS-based constraints, including email-domain and URI-host forms,
malformed IPv4/IPv6 encodings, non-contiguous CIDR masks, nonzero `minimum`, and any `maximum`
distance fail the path rather than behaving as ordinary name mismatches. Processed critical certificate
extensions are `KeyUsage`
(`2.5.29.15`), `SubjectAlternativeName` (`2.5.29.17`), `BasicConstraints` (`2.5.29.19`), and
`NameConstraints` (`2.5.29.30`). `ExtendedKeyUsage` (`2.5.29.37`) is processed whether critical or
non-critical on every certificate in the path: absent EKU and `anyExtendedKeyUsage` remain
unrestricted, while every other EKU must intersect
`KeyTrustPolicy::allowed_extended_key_usages`. The resolver-local and operation policy sets are
independent approvals, so a purpose must appear in both when `VerifyContext` composes them. Their
default empty sets therefore reject TLS-, code-signing-, and other purpose-restricted paths unless
the deployment explicitly approves that typed purpose at both boundaries. Critical
`CertificatePolicies` (`2.5.29.32`) still fails closed because policy-tree processing is not
implemented.
When `X509Data` supplies multiple selector categories, every
category must match certificates on the same selected, policy-valid path rather than unrelated
certificates from the lookup pool.

`VerifyResult::status` reports core validation: `Valid` means the cryptographic signature and
every `<SignedInfo>` reference succeeded. `Invalid(reason)` means core validation completed but
failed, such as a `<SignedInfo>` digest mismatch or invalid signature value.

When `VerifyContext::process_manifests(true)` is enabled, Manifest parsing starts only after the
`<SignedInfo>` references and `SignatureValue` both validate. Each authenticated Manifest reference
then has an independent status in `VerifyResult::manifest_references`. A failed Manifest reference
does not change the core `VerifyResult::status`; callers must inspect every Manifest result before
accepting data whose integrity depends on that Manifest. An empty Manifest result list is not proof
that the input contained no Manifest. `VerifyContext::process_manifests(false)` leaves the list empty
because Manifests were not processed; core validation failures and unsigned, unreferenced, or
structurally excluded Manifest blocks can also produce an empty list. Callers must distinguish the
disabled state from an enabled pass with no authenticated Manifest references.
Successful Manifest references whose transforms preserve the referenced XML structure extend the
authenticated set recursively. A sibling Manifest reached through such a reference is processed
once; failed digests and node-set transforms that discard structure never extend that trust frontier.
Manifest references obey the same per-reference transform-count ceiling and transform allowlist as
`<SignedInfo>` references; a violation is recorded in that Manifest reference's independent status.
They also share `ResourcePolicy::max_references` with `<SignedInfo>`: every parsed Manifest
reference consumes that operation-wide budget, including entries whose transforms are unsupported
and retained only as independent failure results. Exhausting an operation-wide resource limit while
processing a Manifest reference ends `verify()` with an error instead of a per-reference status.

Malformed `XMLDSig` structure, unsupported algorithms in core signature processing, disallowed URIs
in `<SignedInfo>` references, and inconsistent `KeyInfo` metadata are processing errors rather
than validity statuses. Other Manifest policy violations and unsupported transforms remain
independent per-reference statuses as described above. Treat both `Invalid(reason)` and an API
error as a rejected document; never continue an authentication flow after either outcome.

External references are disabled by default. Verification and signing callers must both allow
their URI class with `UriTypeSet` and provide every payload through
`VerifyContext::external_resources` or `SignContext::external_resources`; neither operation
performs network or filesystem I/O. A verifier that fetches payloads itself can hand
`VerifyContext::lazy_external_resources` a `LazyExternalResources` instead: the core asks its
source for a listed URI only when it dereferences that resource, after the `SignatureValue`
verified, so a forged signature makes the caller fetch nothing. Resources are fetched one at a
time as their references are digested, each within what the aggregate limit leaves; a fetch that
fails reports the octets it transferred, which the limits count as a found resource's. Bytes
supplied up front are reserved from the aggregate limit from the operation's start, so a
stylesheet reads within what they leave. A stylesheet reading one of those resources itself may
use that resource's own reservation as well: the first read of a supplied resource, by a
reference or a stylesheet, releases its reservation and charges the octets it read, so a later
read of the same resource is charged again. A stylesheet read that finds the resource missing
charges the octets it transferred and keeps the reservation, which a later read of the supplied
bytes still uses. Size the aggregate limit for every read the operation makes. A `LazyExternalResources` declares the resources its source
serves from bytes the caller already holds with `with_supplied`, and they are reserved alike. A
caller running a chain on its own hands it `UriReferenceResolver::chain_usage`, taken where the
chain starts: the octets read and the resources still reserved at that point. A caller that runs
an operation's chains in parts builds the reservation once with `SuppliedReservation::reserving`,
releases a resource it reads outside the chains with `SuppliedReservation::release`, and hands the
same reservation to every part; the C API does this for the bytes added to a context. The
reservation records only which resources are still unread: each part also takes the whole
`ChainUsage` the earlier parts left, whose `external_resource_bytes` counts the octets read and
whose `reads_ended` says whether a refusal ended the reads. Reads through a `UriReferenceResolver`
hand both on in its `chain_usage`. A read the caller makes outside the chains adds its octets to
`external_resource_bytes`; `ReadsEnded` has no public constructor, so a refusal of such a read
cannot be recorded there, and the caller stops the operation instead of running a later part. Key material
an external `KeyInfoReference` or `RetrievalMethod` names is read before the signature is
checked, so it never comes from that source. The two sources are alternatives, and the one set
last replaces the other: a verifier that needs external key material supplies every resource,
payloads included, with `VerifyContext::external_resources`. A caller that fetches resources
itself asks the operation which ones it needs: `VerifyContext::key_resources` lists the external
`RetrievalMethod` and `KeyInfoReference` resources the selected signature's `KeyInfo` reads before
the signature value is checked, and `SignContext::needed_resources` the external `Reference`s of
the template (also on a `SignContext::without_key`, before the signer chose its key). Each
`ExternalResource` names its kind, its element, the URI as written and the key the bytes are
supplied under; a resource several elements name is listed once, on the first of them in document
order. A supplied external `KeyInfo` document is read, so what it names is listed by the next
call. A verified signature's `Reference`s are never listed before the signature value
verified.

A resource is supplied under its URI resolved against XML Base, without a fragment: RFC 3986
section 3.5 keeps the fragment out of the resource's identity, so `doc.xml#a`, `doc.xml#b` and
`doc.xml#` are all supplied as `doc.xml`. An empty fragment names the whole resource. A non-empty
one selects part of it, which `XMLDSig` 1.1 section 4.4.3.2 leaves optional, so
`TransformPolicy::external_resource_fragments` decides: `Refuse`, the default of every profile
except the compatibility ones, fails the Reference rather than cover the whole resource;
`Dereference` (the `XmlSecCompatible` and `LegacyVerify` profiles, as libxmlsec1 does) parses the
supplied bytes under the operation's XML input policy and parse work budget and selects in them as a
same-document fragment selects: a bare name the element carrying the ID without comments,
`xpointer(id('ID'))` with them, `xpointer(/)` the whole document. The ID is found under the standard
spellings and the context's registrations, as in the signed document; an enveloped-signature
transform has no signature to remove there and fails. The evidence fingerprints the resource's
bytes. Individual resources are limited to 8 MiB and the
complete map to 32 MiB. The same aggregate ceiling is charged again per successful dereference,
so repeatedly referencing one map entry cannot multiply transform work or retained diagnostics
without bound. Signing dependency analysis and actual digest execution share that aggregate
budget across reparsed document generations. External key retrieval has an independent policy boundary: callers must
also opt in with `VerifyContext::allowed_retrieval_method_uri_types`. Allowing external signed
payloads never implicitly allows external key material. `RetrievalMethod` currently accepts
untransformed external `rawX509Certificate` data, untransformed direct same-document `X509Data`,
and the Merlin same-document `X509Data` `XPath` selection. Relative external `Reference` and
`RetrievalMethod` URIs are resolved against the owning element's effective `xml:base` using RFC
3986 before lookup, so resource-map keys must use that resolved URI. The compiled resource policy
bounds both inherited `xml:base` components and cumulative URI-resolution bytes across external
References, `RetrievalMethod`, Reference transforms (an XSLT transform's stylesheet, its modules,
its input, its `document()` targets and its result tree included), and `SignedInfo` C14N 1.1
fixup; implementation
ceilings are 64 components and 1 MiB per operation. Other retrieval transform chains fail closed
instead of being ignored.
XMLDSig 1.1 `KeyInfoReference` has separate source and URI policy gates plus a
bounded recursion depth. Same-document and caller-owned external targets must
resolve to exactly one `KeyInfo`; missing targets, non-`KeyInfo` targets, and
cycles fail closed. Fragment lookup and nested references inside an external XML
document use that document's ID namespace. Its fetched resource identity is the
RFC 3986 base for relative nested references, with inherited `xml:base` applied
on top before lookup. The mandatory `URI` attribute may be empty: under
`Reference` URI semantics it selects the current document, and element-valued
key lookup requires that document's root element to be `KeyInfo`. Empty
self-references still fail through the ordinary cycle detector. All nested
external dereferences
consume the operation's shared aggregate external-resource budget and never
trigger implicit I/O.
Callers that inspect template or signature metadata before running a complete
operation can use `materialize_signing_key_info_references` or
`materialize_verification_key_info_references`. Both entry points recursively
expand `KeyInfoReference` under the same candidate-work, depth, cycle, target,
parser, and external-resource bounds as the complete operation. Retrieval
methods nested in an external referenced document are processed while that
document's URI context is active. Same-document `RetrievalMethod` sources remain
unmaterialized for the complete signing or verification pipeline to process.
The entry points differ only in the typed policy applied at the boundary and
consume their caller-configured `UriReferenceResolver` to bind a fresh
operation-scoped external-resource budget before any dereference.

Direct policy-free calls on `HmacVerificationKey` enforce the secure default
HMAC key and output minima. Compatibility truncation is available only through
the policy-aware hooks used by `VerifyContext` with an explicit `HmacPolicy`.
Both `HmacVerificationKey` and `HmacSigningKey` own their secret bytes in
zeroizing storage, so dropping either key overwrites the retained secret before
releasing its allocation.
`VerifyContext::allowed_transforms` applies to Reference transforms and implicit C14N,
the declared `SignedInfo` canonicalization method, and supported `RetrievalMethod` transforms.
Allowing `XPath` for signed payload processing therefore also explicitly permits the bounded
Merlin `X509Data` retrieval selector; omitting `XPath` rejects that key-retrieval path.

CRL checking is meaningful only inside authenticated X.509 path validation. A policy that enables
CRLs without enabling certificate-chain validation is rejected during context construction rather
than silently accepting a control the resolver cannot enforce.
CRL structure is validated before authority-key applicability is selected: duplicate CRL or
CRL-entry extension OIDs fail closed.
Applicable CRLs must include the RFC 5280 `nextUpdate` field and the verification time must remain
inside the bounded `thisUpdate` through `nextUpdate` validity window.
A CRL may be signed by another key of the issuer than the one that signed the certificate, as after a
CA key rollover. Every supplied certificate with the issuer's name is then tried: it must verify the
CRL, be allowed to sign CRLs, and have a valid path to the trust anchor the signer's path ends in, the
same name with the same key (RFC 5280 section 6.3.3 (f)). `KeyTrustPolicy::crl_issuer_anchor` admits any
configured anchor instead; the libxmlsec1-compatible profiles select that. The supplied CRLs apply to
the CRL issuer's path too: a revoked key authenticates no CRL, and a CRL whose issuer's status cannot be
established refuses the path. A CRL is no evidence about the key that signed it. When CRL signers revoke
each other, neither signer's CRLs are passed over: what they would refuse were their signer valid is
refused, a certificate they list as well as an expired CRL or a delta CRL without its complete CRL. A
CRL that none of the certificates signed is passed over.
A delta CRL is evaluated together with the complete CRL it binds to under RFC 5280 section 5.2.4:
same issuer, key and scope, a critical `deltaCRLIndicator`, and a complete CRL number from
`BaseCRLNumber` up to but excluding the delta's own. The newest bound delta decides, and its
validity window governs the pair, so a current delta keeps an expired complete CRL usable while an
expired delta is refused even over a current one. An applicable delta bound to no supplied complete
CRL fails closed.
The `removeFromCRL` reason lifts an entry only from a delta CRL and is rejected in complete CRLs.
URI subject alternative names
likewise require one RFC 3986 authority, including syntactically valid userinfo, before their host
can participate in `NameConstraints` matching.
Critical `NameConstraints` also retain their DER structure during validation: the extension must
contain at least one permitted or excluded subtree, every present subtree collection must be
non-empty, and unsupported minimum/maximum distance fields fail closed.

Internal DTD declarations are disabled by default. Verification requires the operation's
`VerificationPolicy::xml.allow_internal_dtd` decision; the
`VerifyContext::allow_internal_dtd(true)` convenience method updates that same policy snapshot
rather than bypassing a separate policy gate. The decision applies consistently to the signed
document and caller-supplied detached XML parsed by node-set transforms. Direct transform callers
use `execute_transforms_with_policy` with the same `VerificationPolicy::xml` allowance. Signing uses
`SigningPolicy::xml.allow_internal_dtd` across its complete pipeline. External entity resolution
remains disabled. Internal-DTD ID declarations are carried into the shared semantic DOM and ID
index without implicit external DTD loading. Other attribute names require an explicit
request-scoped ID registration. Without the `xslt` feature an authenticated Manifest reference
using the XSLT transform is reported as an invalid per-reference result without changing core
`SignedInfo` validity.

## XSLT Transform

The optional `xslt` feature executes the XSLT transform
(`http://www.w3.org/TR/1999/REC-xslt-19991116`, `XMLDSig` 1.1 section 6.6.5) with the safe-Rust
XSLT 1.0 engine of the [`xml-sec-xslt`](../crates/xml-sec-xslt/README.md) crate. `Transform::Xslt` carries an `XsltStylesheet`: the markup of the `<Transform>`
content. An `xsl:stylesheet` or `xsl:transform` element must be the sole content of its
`<Transform>` (comments, processing instructions and whitespace aside); anything else,
including a simplified stylesheet, is refused when the transform is parsed. A parsed signature compiles the stylesheet element as its document parsed it, with
entity and character references already replaced. Markup given to `XsltStylesheet::new` is
written into generated signatures unchanged; a stylesheet parsed from another document is
written with the namespace declarations and `xml:space` it inherited there, so it does not
depend on that document.

The transform consumes octets. Node-set input is first converted with inclusive C14N 1.0, binary
input is used as is, and the serialized result tree (with its XML declaration for the `xml`
output method) is passed to the next transform or digested. Detached resources carry their
resolved URI with their borrowed bytes (`TransformData::Resource`), so relative unparsed-entity
identifiers use the document entity's base URI. A following node-set transform parses the output again.

Execution is bounded by the operation's policy:

- `TransformPolicy::allowed_algorithms` decides whether XSLT may run at all; secure profiles
  exclude it, while the default and libxmlsec1-compatible policies permit it when built.
- `ResourcePolicy::max_xslt_work` bounds each kind of XSLT work (stylesheet capture/serialization,
  `XPath` evaluations and steps,
  extension calls, pattern tests, template applications, sort comparisons, key entries, result
  nodes and messages) across every XSLT transform of the operation, including native parameter
  parsing before execution, and
  `max_xslt_output_bytes` bounds their cumulative serialized output.
- `max_xslt_workspace_bytes` bounds the memory one transform holds at once: owned octet-input
  buffers (including implicit C14N), decoded input, compiled stylesheet, compiler validation buffers,
  retained DTD declarations, entity expansion, attribute staging, open-element frames, parsed input tree and execution
  share it. Buffer growth admits both old and replacement allocations.
  `max_xslt_recursion_depth`
  bounds compilation and template recursion. Scoped replay decodes the input into the current
  query's memory account and reserves the workspace from what remains; the query's remaining
  work bounds every pass over the stylesheet (its serialization from the signature's tree
  included) and the input, each paid before it runs, and the execution itself, including
  serialized output bytes. The output-byte quota remains independent of this work ceiling.
- Stylesheet and input documents obey the XML document (encoded input bytes included), node,
  depth and namespace-binding limits, and every parser pass over them is charged to
  `max_xml_parse_work_bytes`. A document type declaration in binary input follows
  `xml.allow_internal_dtd`, as for any other reparsed transform output.
- A failed execution consumes the work it did, so a Manifest that keeps verifying after one
  reference fails cannot spend the allowance again.

`TransformPolicy::xslt_stylesheet_semantics` decides how the stylesheet is read:

- `Specification` (the default) reads it as the element of the signed document it is: every
  namespace in scope at it applies, including those declared on `<Signature>` or the
  document's root (Namespaces in XML 1.0 section 6.1), and literal result elements copy them
  unless `exclude-result-prefixes` names them (XSLT 1.0 section 7.1.1); an ancestor's
  `xml:space="preserve"` keeps its whitespace-only text (XSLT 1.0 section 3.4). A prefix bound
  nowhere in `exclude-result-prefixes` or `extension-element-prefixes` is a stylesheet error.
- `Libxmlsec1` compiles the `<Transform>` content alone, as libxmlsec1 does, so declarations
  outside it are lost, and skips an unbound prefix in those lists after a warning, as libxslt
  does. The `XmlSecCompatible` profile and the native CLI select it, so their signers and
  verifiers agree with libxmlsec1 digests.

Both modes preserve comments and processing instructions beside the stylesheet root;
`document('')` observes them as part of the stylesheet document (XSLT 1.0 section 12.1).
Whitespace-only siblings are omitted from that document, including decoded carriage
return references; whitespace inside the stylesheet retains its XSLT meaning.

A stylesheet reads an external resource (`xsl:import`, `xsl:include`, an external `document()`)
only when two things agree. The policy's `uris.stylesheet_resources` must admit the resource's
location once resolved: no profile admits any, so a policy built in code grants it
(`UriPolicy::with_xmlsec1_caller_resources` names what libxmlsec1 reads through its
application's callbacks, the value the C library selects). The request must also supply a
`xmldsig::StylesheetResources` source through
`VerifyContext::stylesheet_resources`, `SignContext::stylesheet_resources` or
`DecryptContext::stylesheet_resources` (the trait's documentation shows a source).

Under `Specification` semantics the effective `xml:base` of the stylesheet's `<Transform>`,
resolved when the stylesheet runs under the operation's XML Base limits, is the base the
stylesheet inherits; `xml:base` attributes of the stylesheet element and of the elements inside
it refine it. A module reference (`xsl:import`, `xsl:include`) and a `document()` call whose
first argument is a string and that has no second argument resolve against the base of the
stylesheet element they appear on; a second argument supplies the base instead, its first node's,
and without one a node-set first argument resolves each node's value against that node's own
base, which for the transform's input is the input document's (XSLT 1.0 sections 3.2 and 12.1). With the `<Transform>` base `https://example.org/root/` and
`xml:base="sub/"` on the stylesheet, an include of `part.xsl` reads
`https://example.org/root/sub/part.xsl`. A `<Transform>` in a document a decryption retrieved
(a `RetrievalMethod` or `KeyInfoReference` target) inherits that document's URI under its
`xml:base` values, as its reference URI does (XML Base section 4.2). A resolved path has its `.`
and `..` segments removed (RFC 3986 section 5.2.4), so `../common.xsl` under `/styles/` reads
`/common.xsl`. `Libxmlsec1` compiles the content alone, without an inherited base, as libxmlsec1
does. The inherited base is the placement's, not the stylesheet's:
`XsltStylesheet::source` returns markup whose relative references resolve against the base of the
`<Transform>` it is placed in. The core calls the source with the resolved URI, the purpose of the
read and the most bytes the operation can still take and a document can hold, and charges what it
returns, and the octets a failed read
transferred, to the same per-resource and aggregate external-resource limits as external
References: each resource to the per-resource limit, all of them together to the total. The
stylesheet itself is a transform parameter, not a read, and is not charged there. A stylesheet
and each of its modules is held to the document size on its own; the modules read through the
source are bounded together by the external-resource limits, and the stylesheet with its modules
by the XSLT workspace and `max_xml_parse_work_bytes`, not by the document size. A read resource is XML input of the
operation: the engine admits its decoded text before parsing it, so a document type declaration
follows `xml.allow_internal_dtd` and the node, depth and namespace limits apply, with every pass,
the engine's own parse included, charged to `max_xml_parse_work_bytes` and to the current query,
and the check held within the XSLT workspace the engine still has. A location outside the grant,
no source, a source's refusal or an exhausted limit fails with `PolicyViolation::Uri` or
`PolicyViolation::ResourceLimit`, and a refusal by the source ends the operation's stylesheet
reads. A resource past the document size, or its depth, node or namespace-binding limit, each of
which bounds one document on its own, is refused for its Reference alone: it makes that
Reference `ReferencePolicyViolation` and verification goes on, though the octets it transferred
are charged to the operation's external-resource total and leave less of it to later References.
An exhausted shared limit fails the verification. A `document()` resource the source reports missing is an empty node-set (XSLT 1.0 section
12.1), and a missing imported or included module makes its Reference `ReferenceUnavailable`
(`TransformError::ExternalResourceUnavailable` from a standalone chain). A read resource past an
XML input limit the policy sets (its node, depth or namespace-binding limit) is
`TransformError::Policy` with `PolicyViolation::ResourceLimit`; one that fails XML admission
otherwise (for example a document type declaration while `xml.allow_internal_dtd` is off) is
`TransformError::XmlParse`; invalid stylesheets or execution failures are
`TransformError::Xslt`. None of them is a digest mismatch.

## Current Scope

The optional `legacy-algorithms` feature adds MD5 and RIPEMD-160 reference digests,
RSA-MD5/RSA-RIPEMD160, HMAC-MD5/HMAC-RIPEMD160, and ECDSA-RIPEMD160. Secure library
defaults reject these methods even when compiled. Explicitly allow signature methods through
`VerificationPolicy::signature_algorithms` / `SigningPolicy::signature_algorithms` and reference
digests independently through `digest_algorithms`. Permitting a signature never permits its
reference digest implicitly. The same digest policy gates `X509Digest` certificate selectors,
including embedded certificates, configured lookup certificates, `KeyInfoReference`, and
`RetrievalMethod`, before selector hashing. ECDSA-RIPEMD160 retains independent curve selection.
These are
historical interoperability mechanisms, not recommended algorithms for new documents.

Implemented signature methods include DSA-SHA1/SHA256; HMAC-SHA1/SHA224/SHA256/SHA384/SHA512;
RSA PKCS#1 v1.5 with SHA-1/SHA224/SHA256/SHA384/SHA512; RSA-PSS with SHA-1,
SHA224/SHA256/SHA384/SHA512 and SHA3-224/256/384/512; and ECDSA
SHA-1/SHA224/SHA256/SHA384/SHA512 and SHA3-224/256/384/512. ECDSA selects P-256, P-384, or P-521
from the key independently of the hash identifier. Digest methods include
SHA-1/SHA224/SHA256/SHA384/SHA512 and SHA3-224/256/384/512. `EdDSA` supports pure Ed25519,
Ed25519ctx, Ed25519ph, Ed448, and Ed448ph with their distinct RFC 8032 domain separation.
HMAC output can be omitted for full width or explicitly truncated on an octet boundary, subject to
`HmacPolicy` key and output minima.
The selected length is checked before reference resolution or transforms in both signing and
verification, and before signing-key callbacks. Unsupported signature methods retain a typed
`SigningError::ParseSignedInfo(ParseError::UnsupportedAlgorithm)` error during signing preflight.
This early parameter check does not query key metadata; template signing queries it once in
the key preflight before producing the signature.

`SignatureBuilder::signature_context(SignatureContext)` writes the context bytes as the
`SignatureContext` child of `SignatureMethod`, inside `SignedInfo`: the element in the
`http://www.w3.org/2026/08/xmldsig-more#` namespace that draft-eastlake-rfc9231bis-xmlsec-uris-12
section 3.3.17 defines. Contexts are limited to 255 octets by the cryptographic wire contract.
Verification and template signing read the context only there, at most one; an absent element is
the empty context, and an element of that name in a `ds:Object` is the Object's content. The
element is refused with any method that takes no context, `eddsa-ed25519` included, empty or not,
and `eddsa-ed25519ctx` requires a nonempty one, as RFC 8032 section 5.1 does: signing and
verification refuse it without one (`ParseError::SignatureContextRequired`, and
`SignatureBuilderError::SignatureContextRequired` from the builder). The `EdDSAContextString`,
`MLDSAContextString` and `SLHDSAContextString` elements of libxmlsec1 1.3.13's experimental
namespace are not read. Parsing enforces text and decoded-width bounds before allocating
context storage and rejects malformed Base64, nested elements, and incompatible parameters.
libxmlsec1 does not read the context element for pure Ed448; it does for Ed448ph. This library
supports pure Ed448's RFC 8032 context through the same element and validates it against RFC
8032 section 7.4's known-answer vector. For reciprocal pure-Ed448 interoperability with
libxmlsec1, use an empty context.

The optional `experimental-pq` feature compiles ML-DSA-44/65/87 and
SLH-DSA-SHA2-128f/128s/192f/192s/256f/256s. Their XML signature identifiers are those of
draft-eastlake-rfc9231bis-xmlsec-uris in the `http://www.w3.org/2026/08/xmldsig-more#` namespace,
as upstream libxmlsec1 uses them; the draft is not yet an RFC and may still change them. The
`http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#` identifiers of libxmlsec1 1.3.13 are not
recognized. Compilation alone does not grant
permission: signing and verification require an explicit algorithm allowlist in the immutable
operation policy. The `XmlSecCompatible` profile verifies every one the provider supports, as
libxmlsec1 does when built with them; the libxmlsec1-compatible C library takes them from that
profile and signs with them as well, and the `xmlsec1` command admits them. PKCS#8 and SPKI use RFC 9881/RFC 9909 encodings. ML-DSA import accepts
seed-only, expanded-only, and consistent seed-plus-expanded keys; expanded imports are checked
before signing. See [the maintained `RustCrypto` patch](ml-dsa-patch.md) for provenance,
validation, and reproduction. These key primitives are dispatched through `CryptoProvider`.

The optional `dstu4145` feature verifies DSTU 4145 signatures with the GOST 34.311 and
DSTU 7564-256 digests, in XML, in X.509 paths and in CMS `SignedData`. No registry assigns XML
identifiers to them, so the library follows the ones in the test signatures published by the
Central Certification Authority of Ukraine; the 384 and 512-bit DSTU 7564 methods have no
published example and stay unknown. These URIs have no parameter for a substitution table, so
GOST 34.311 means table number one and a key stating another is refused. Custom curves need
primality evidence that a certificate does not carry, so only named domains and explicit copies
of them are accepted. The feature grants no permission: digests, signature methods and, for
certificates and CMS, `certificate_signature_algorithms` must each be allowed by policy. These
methods only verify.

`HMACOutputLength` uses XML Schema integer syntax (including XML whitespace and
an optional leading plus), not Unicode whitespace. `XMLDSig` 1.1 requires at least 80 bits and
half the hash width; the default policy tightens that floor to at least 128 bits. Arbitrary
non-octet truncation accepted by some legacy implementations is not `XMLDSig` 1.1 conformance.

RSA-SHA1, DSA-SHA1, HMAC-SHA1, and ECDSA-SHA1 are legacy algorithms disabled by default.
Verification requires an independent opt-in: `None` in the general
`VerificationPolicy::signature_algorithms` allowlist does not bypass
`VerificationPolicy::key_trust.allowed_legacy_signature_algorithms`, where callers must explicitly
opt in to each legacy method needed by that operation. Signing requires the method in an explicit
`SigningPolicy::signature_algorithms` allowlist; selecting a SHA-1 method in document content never
enables it. `KeyTrustPolicy::rsa_keys` and
`KeyTrustPolicy::dsa_keys` separately enforce key-strength minima on resolved verification keys and
on issuer keys used to authenticate certificate paths and applicable CRLs; their secure defaults
are 2048 bits. Compatibility operations may lower the DSA minimum to 1024 bits, but the
non-configurable DSA implementation ceiling remains 3072 bits.
Built-in keys supplied directly through `VerifyContext::key` enforce the same immutable operation
policy as keys produced by `DefaultKeyResolver`; selecting a key source cannot tighten or weaken
the configured minimum. Custom opaque `VerifyingKey` implementations remain responsible for key
metadata that the core cannot inspect.
Selecting the algorithm in untrusted XML does not opt the operation into legacy cryptography, and
this gate runs before key resolution.
X.509 path and CRL authentication additionally supports standard RSA-PSS with SHA-256/SHA-384/
SHA-512 parameters, including RFC 4055 issuer-key restrictions, and Ed25519/Ed448.
With `experimental-pq`, the provider also authenticates pure ML-DSA and supported
SLH-DSA-SHA2 certificate/CRL signatures using the empty PKIX context, independently
of the XML context parameter. Certificate/CRL
permissions come from `KeyTrustPolicy::certificate_signature_algorithms`, independently
of the XML signature allowlist. `None` permits supported classical methods but rejects PQ;
`Some(CertificateSignatureAlgorithms::Allowlist(...))` permits only exact listed methods
(including RSA-PSS digest, MGF digest and salt length). The compatibility CLI explicitly
selects `AllSupported`, leaving provider capability and strict `AlgorithmIdentifier` validation
in force without artificially restricting PSS salt lengths. This borrowed permission reaches
candidate path selection, complete path and CRL
validation before provider dispatch. Compiling `experimental-pq` alone never grants trust.
Permission rejection removes only the affected candidate path; another permitted path to an
explicit trust anchor remains usable. If no permitted path exists, the policy rejection is returned.
The hashes that identify certificates in OCSP responses (the issuer in a `CertID` and, always by
SHA-1, a responder named by its key: RFC 6960 sections 4.1.1 and 4.2.1) have their own
permissions, `KeyTrustPolicy::ocsp_cert_id_digests` and `KeyTrustPolicy::ocsp_responder_by_key`.
They protect no content, so `digest_algorithms` neither admits nor refuses them. An extension
obtains a digest under each from `VerifiedSession::ocsp_cert_id_digest` and
`VerifiedSession::ocsp_responder_key_digest`, or under both, for a check that takes one digest,
from `VerifiedSession::ocsp_identification_digest`. The digest for CMS and timestamps stays
`VerifiedSession::cms_provider`.
Legal XML Base64 whitespace in context and `SignatureValue` text consumes the operation's
document resource budget; normalized payloads retain their protocol and implementation width limits.
Signature
`AlgorithmIdentifier` parameters are validated before provider dispatch: DSA, ECDSA, `EdDSA`,
and these post-quantum methods
require absent parameters; RSA PKCS#1 accepts NULL or absent; RSA-PSS requires valid typed
parameters. An `id-RSASSA-PSS` issuer key with absent parameters imposes no parameter restrictions,
as required by RFC 4055 section 3.3; present key parameters constrain the signature hash, MGF,
minimum salt length, and trailer field. Implicit external resource loading is not supported.

## Scoped Authenticated Reference Replay

`with_verified_request` verifies an existing `XmlDocument` once and lends a
`VerifiedSession` to a continuation. The session retains the original document
generation, selected provider, immutable policy, captured external resource map,
authentication state and remaining operation budgets. Additional scoped storage,
scalar inspection and terminal C14N scratch use the supplied current shared `Work`.
Sessions, like the rest of verification, are available without `std`.

Select the exact successful Signature with `select_signature` when continuing
under the producer's original Work. For an independently funded continuation, use
`session.with_query(signature, &current_work, |selected| { ... })`. Selection,
catalogue/hash/key inspection, property resolution and replay then use that
current execution's local ceiling and aggregate account. Retained session
allocations keep their original charge; a new query does not reset the original
compiled policy allowances or change the provider/document identity. Borrowed
query capabilities cannot escape the callback; independently owned output may.
Owned URI, replayed Reference layout, transform-policy and timestamp-method
diagnostics also retain their current-query capacity charge until the error is
dropped; a rejected transform URI is reported as
`DsigError::AccountedPolicyAlgorithm`. If that storage cannot be admitted, the
result is the original typed resource failure rather than an unaccounted copy
of the URI, missing ID, algorithm or element name. Replay charges every
Reference and timestamp-method text node by its byte length before checking it
for mixed content.
All implemented transform branches,
parser/DOM construction, `XPath` workspaces, binary/XML transitions and terminal
C14N admit their work and actual capacity before allocation or receiver effects.
XSLT stylesheet serialization and XML preflight use the current query's Work and
storage before the native engine workspace is reserved. Decoding admits buffer growth
before allocation and retains its capacity charge until source parsing finishes.
Stylesheet text is released after compilation; subsequent engine stages may admit freed capacity again
without releasing the charge covering the compiled tree.

The selected handle's
`visit_authenticated_references` visitor supplies original Reference identity,
`SignedInfo` or Manifest parent, original URI/Type, resource provenance and any
historical result. `Complete`, `Unchecked` and `Incomplete` describe discovery,
not payload digest validity or signer trust. Authenticated Manifests can be nested
or outside Signature. Unsigned instructions are excluded, and visitor refusal
stops immediately with its original typed cause.

`resolve_reference` reads an authenticated original property's expanded attribute
or simple content through the same URI/ID registrations and XML Base kernel.
Absent, malformed, unsupported, detached, unresolved, wrong-target and
unauthenticated dispositions are separate from terminal processing/resource errors.

`replay_reference` streams transform output to a fallible receiver without
rechecking the historical digest algorithm. The original policy's transform
count/permissions still apply before execution; Manifest instructions require
`ManifestProcessing::Process`, otherwise processing returns
`PolicyViolation::ManifestProcessingDisabled`. An authenticated unchecked
catalogue entry does not grant permission to execute it.
`ReferenceOutput` uses `XMLDSig`'s
implicit C14N 1.0 for a final node set. `Timestamp(original_method)` instead uses
that original `CanonicalizationMethod` and `PrefixList`. An explicit final C14N
transform or other final octets always takes precedence: octets are not parsed
or canonicalized merely because timestamp mode was selected. Missing admitted
external bytes return `Unavailable`, not successful empty output. Empty supplied
bytes are valid input. No network/filesystem acquisition is implicit.

Enveloped transforms use their actual containing Signature, not necessarily the
Signature selected by the continuation. With no containing Signature in the source,
the mandated `XPath` selects no nodes, as specified by
[XMLDSig 1.1 section 6.6.4](https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-EnvelopedSignature).
This source fact stays distinct from a Signature disappearing only from an
intermediate transform result.
Historical Manifest digest verification uses this same original Reference
context. Enveloped cannot run on an unrelated external or base64-decoded XML
document; only tracked canonicalization preserves identity across serialization.

Raw final octets consume receiver work, not canonicalization output allowance.
Actual C14N output consumes the remaining aggregate canonicalization budget;
output and XML Base limits retain typed policy violations, and a partial output
limit failure exhausts the spent allowance before a later replay.

Receiver refusal remains `ReplayError::Receiver(E)`; XML/policy/resource refusal
is `Processing`. Both stop output immediately. Repeated replay spends remaining
budgets rather than resetting them; reentrant replay is refused. The continuation
may return independently owned evidence or copied identities, never a borrowed
document/operation capability. Consumers remain responsible for their format
requirements and acceptance decisions.

`xmldsig::extension::boolean_attribute` reads an exact expanded attribute without
allocation and preserves absence separately from explicit false/malformed values.
It does not authenticate the owner or supply application-profile defaults.

## Exact Scoped XML Inspection

The `xmldsig::extension` module exposes paid inspection of the original semantic
document without another XML parser. `visit_direct_attributes` visits every
non-namespace attribute once, preserving its owner identity, expanded name and
XML-normalized value. `visit_in_scope_namespaces` exposes bindings separately;
these are the in-scope namespace axis, not evidence of direct declarations.

`with_scalar` reads an original `LexicalSource::Attribute` or `SimpleContent`
under the current generic `Work`. Its scoped callback receives the original
XML-normalized lexical text independently of the schema outcome. Absent,
complex content, malformed base-type syntax and unsupported schema types are
distinct from document/resource failures and the callback's own typed error.
Temporary joining and XSD whitespace collapse use accounted storage only when
borrowing cannot suffice, and release it on success or refusal.
The known linear-pass bound is admitted before joining fragments. If both Work
and join capacity are insufficient, Work refusal precedes the allocation request;
`OwnedVec` independently admits the actual copying and retained capacity.

Supported base types are XSD 1.0 `boolean`, `integer`, `QName`, `dateTime`, `ID` and `anyURI`.
`ScalarType::Integer` returns the marker `ScalarValue::Integer` for a valid
optional sign followed by one or more ASCII digits, with schema XML whitespace
handling. Arbitrarily long values, leading zeros and signed zero remain valid;
no machine-number conversion, canonicalization or normalized string is produced.
Contiguous validation, even of malformed internal whitespace, needs no owned
capacity. This is base `integer` validity, not derived-type range/facet validation
(for example `int` or `nonNegativeInteger`), authentication or profile acceptance.
`ScalarType::QName` returns `ScalarValue::QName(QNameValue { namespace,
local_name })`, borrowing the expanded value from the original owner's namespace
context and the scoped lexical text. Namespace absence is `None`; an empty default
declaration removes that binding. Prefixes are case-sensitive, are not Unicode
normalized, and may be inherited or rebound. The `xml` prefix is implicitly bound.
The default namespace applies to unprefixed `QName` **values**, including `xsi:type`,
even though it does not apply to unprefixed attribute **names**. This follows
[XSD 1.0 Structures section 3.15.3](https://www.w3.org/TR/2004/REC-xmlschema-1-20041028/#src-qname).
Malformed `QName` syntax is `Malformed`; valid syntax with an undeclared prefix is
`UnboundPrefix(prefix)`. Neither is a processing exception or a type declaration.
Contiguous input needs no normalization allocation; split lexical input uses the
existing accounted join. Namespace lookup is paid through current Work before
binding comparison or returning its URI. Select `xsi:type` as an attribute with
namespace `http://www.w3.org/2001/XMLSchema-instance` and local name `type`.
Existing direct-attribute/boolean inspection handles other original xsi values;
declaration lookup, derivation/nillability, hints and profile acceptance remain
consumer responsibilities. No schema fetch, schema engine or `SchemaValid` claim
is introduced.
`DateTimeLexical` preserves arbitrary year/fraction digits and absent timezone;
it describes lexical components, including hour 24 and XSD 1.0's second 60,
not normalized UTC fields or proof that a UTC leap second occurred. Unlike
libxml2's narrower acceptance, XSD 1.0 Appendix D.1 permits second 60.
It does not convert through RFC 3339, floating point or finite-width years.
ID inspection proves only lexical validity and never registers an attribute or
changes existing duplicate-ID handling. URI inspection applies XSD escaping and
generic URI-reference semantics, not a URL/scheme policy; it does not resolve
XML Base, fetch a resource or authenticate its owner. XAdES/profile requirements
and trust decisions remain with the consumer.
The incorporated historical RFC 2732/2373 IPv6 grammar permits decimal IPv4
tail octets with leading zeroes; modern address-parser restrictions do not
silently replace that XSD 1.0 lexical contract.

## Original Tree Navigation and Operation Lookups

`inspect_node`, `first_child` and `next_sibling` walk the original semantic
document by stable `NodeIdentity`, including text, comment and processing
instruction children. Each step resolves its identities against the current
view, refuses foreign or stale ones, and charges current `Work` first. A sibling
query names its parent; a node outside that parent's children is refused with
`TreeError::NotChild` rather than continuing in another subtree. Sibling steps
are constant time. `subtree_contains` reports ancestor-or-self containment.

`with_base64` decodes an element's XSD 1.0 `base64Binary` simple content with
the `XMLDSig` decoder: the four XML whitespace characters and interleaved comments
are skipped, element children and non-canonical padding are refused. The child
visits and both linear passes are admitted before the first byte is scanned,
and the decoded bytes live in storage of the supplied account only while the
visitor runs.

A `VerifiedSession` also answers operation-bound lookups for extension formats:

- `resolve_bare_name_in` resolves a `#id` URI through this operation's ID
  registrations, fragment unescaping and same-document ID semantics, exactly as
  reference dereferencing does. `XPointer` and non-fragment forms are reported as
  `NotBareName`, and a missing or ambiguous ID as `Unresolved`.
- `resolve_digest_method_in` interprets an original `ds:DigestMethod` under the
  compiled digest policy: `Supported`, `Unsupported` (unknown URI) or
  `Malformed` (no Algorithm). A recognized algorithm the policy forbids is a
  policy error.
- `digest_in` hashes through the selected provider under the same policy and
  returns the output in the supplied account.
- `certificate_path_verifier` lends a `structured_pkix::path::Verify` over the
  selected provider, the certificate-signature permissions and the issuer key
  policy, restricted to the keys of the supplied chain and anchor.
- `certificate_parser` returns a DER parser on a fresh account bounded by the
  operation's `max_x509_work` and `max_x509_workspace_bytes`, and
  `certificate_path_bounds` the path-processor bounds of
  `max_x509_chain_depth`: the limits verification applied to its own
  certificate processing. `execution` lends the request's own execution, so a
  continuation can spend it instead of a separately supplied account.

`X509TrustEvidence::verification_time` returns the exact instant the path
processor used, and `X509TrustEvidence::certificate_identity_in` computes a
certificate's path identity with the mechanism that recorded
`certificate_fingerprints`. A consumer re-checking a validated path finds the
same certificates and evaluates them at the same time; this identity lookup is
not a use of a document digest and is independent of the digest policy.

## Original Signature Hash Uses

Inside `with_verified_request`, `SelectedSignature::signature_method` returns
the original method identity and the typed algorithm captured during the first
verification parse. `visit_hash_uses` visits signature-message, RSA-PSS MGF1 and
authenticated direct/nested Manifest Reference roles with original method,
instruction, Signature and parent identities. These are selected algorithm roles,
not a count of internal primitive invocations or a signer-trust verdict.

Each fact separates its declared algorithm from `Complete`, `Unsupported` or
`Unprocessed` execution state. Digest computation remains recorded even when a
later Manifest error prevents a final `VerifyResult`. An unsupported historical
URI or ignored/fail-fast instruction does not disappear into an empty successful
catalogue. The overall completeness result supplements, rather than replaces,
individual facts and existing verification evidence.

RSA-PSS retains independent message/MGF1 hashes and its original salt length.
Pure `EdDSA` and pure post-quantum methods report an intrinsic suite, not a fabricated
external digest. Ed25519ph reports SHA-512; Ed448ph reports SHAKE256 with its
64-byte output, never SHA3-512 or an identity guessed from output length.

Inspection uses current Work and typed terminal visitor/resource errors. It
neither parses SignedInfo/PSS again nor resolves a key or verifies a signature
again. Ordinary collecting verification uses a monomorphized no-op capture;
scoped receipts retain only accounted metadata, without copying XML or payloads.

## Actual Selected-Key Receipts

`VerifiedSession::with_key_association_in(signature, expected, work, visitor)`
selects an original authenticated Signature and compares its successful key in
one read-only query. Every selection, authentication/receipt gate, provider-domain
check, comparison and callback admission uses the supplied current `Work`, which
may be a different or narrower execution than the producer's. The producer's
completed local work is not replayed; the sealed current Work charges its local
ceilings and aggregate once. No Reference index is built for this key-only query.
Retained receipt storage keeps its original lifetime charge, and a new query
cannot erase the original capture failure or change its policy, generation or
provider. Processing and caller visitor errors remain distinct typed causes.

`SelectedSignature::with_key_receipt` borrows an unforgeable receipt from the
original successful verification. Built-in providers report the actual successful
leaf of a composite key, not the first key or certificate advertised by a resolver.
Only public key material is retained, under the current execution account. HMAC
secrets and private/token key attributes are never copied into receipts.

`associate_key` accepts that receipt and the caller's published PKIX `EffectiveKey`,
including its effective parameters. It rejects another operation, Signature,
document generation or provider before comparison/callbacks. Results are `Same`,
`Mismatch`, or `Unproven`; none establishes certificate authorization or trust.
These two selected-handle methods use the selected handle's Work: the original
execution after `select_signature`, or the current one inside `with_query`.
For key-only association, prefer the single-entry session query above: it avoids
building the Reference index required by a complete selected-signature query.
Reference catalogue, resolution and replay can also use independently supplied
Work through `with_query` as described above.
No resolver, signature verification, fingerprint comparison, or SPKI re-encoding
is performed to manufacture the association.

DSA needs the complete effective y/p/q/g; absent parameters remain unproven.
RSA n/e differences establish Mismatch before comparing PSS restrictions,
including pairs using different rsaEncryption and id-RSASSA-PSS identifiers.
Equal components need equal effective restrictions for Same, not merely
compatibility with the signature method; otherwise they remain Unproven.
Different encodings alone are not a mismatch.
The selected `RustCrypto` provider decodes RFC 8410 Ed25519/Ed448 public keys
with absent parameters and canonical RFC 8032 point encodings. Different valid
keys establish Mismatch; invalid encodings remain Unproven. This adds no
native-to-software fallback and does not re-encode a `SubjectPublicKeyInfo`.
When experimental PQ is enabled, the selected `RustCrypto` provider also compares
the fixed-format ML-DSA and supported SLH-DSA public encodings. Both must have
their parameter-set width and absent original/effective parameters; identical
malformed encodings remain Unproven. Borrowed backend encoded-key types validate
the raw format without copies, matrix expansion or another signature check.
The original parameter field is checked even when `EffectiveKey`'s generic effective
projection treats an explicitly written NULL as absent; this also applies to `EdDSA`.
`RustCrypto` can compare compressed/uncompressed forms on the supported NIST
curves through its own point decoder. The official AWS safe API cannot establish
those aliases, so that case remains explicitly unproven without software fallback.
PKCS11 RSA uses its actual cached public token attributes, without private export.

Custom providers may implement `verify_with_key_receipt` and
`associate_verification_key`. Their defaults preserve verification but return
unproven association. When the receipt carries public material, the session reads
its SPKI and hands the provider the parsed key, an `Execution` for key reads and a
charge for comparison work. Each key read is admitted by the source it reads and the
query's operation: parameters the expected key inherits from an issuer (RFC 5280
6.1.4 (e)), such as an EC curve, are read where the issuer wrote them, under that
certificate's parser session. Comparisons are charged to the supplied query Work
under every ceiling it carries. A resource refusal during any of these reads or
charges is a `SharedExecution` error, never `Unproven`; a key no reader can read is
`Unproven`. A receipt without public material is `Unproven` without reading a key. A custom leaf exposes only its own successful public material
through `VerifyingKey::association_spki`; this does not enable native verification
of an otherwise opaque handle. An ambiguous composite that reports multiple
successes yields no arbitrary winning-key proof. Producer Work pays retained
capacity and each copied public-key byte once through `OwnedVec`; query Work
pays later comparisons. Receipt admission failure cannot
be swallowed by candidate recovery. Ordinary and scoped `RustCrypto`, AWS-LC and PKCS11 verification
share the same bounded candidate traversal and leaf verifier; observing a
successful leaf does not change which candidates are tried.
Resolution and every exposed sibling/nested candidate share the original
`ResourcePolicy::max_key_candidates` allowance. Admission precedes candidate
policy and crypto work; a composite cannot recover from that terminal refusal.
The primitive provider boundary also bounds total fan-out and nesting by its
absolute candidate ceiling. Direct `verify_with_key_receipt` calls preserve an
observer's `WorkExceeded` from either event as terminal, even when a composite
swallows it: no later leaf or observer callback runs and no success is returned.

## `KeyInfo` Candidates

A consumer that builds certificate paths with its own trust inputs needs the key material a
verified signature offered, bound to the exact elements that verification read.
`VerifiedSession::visit_key_info_candidates_in(signature, work, visitor)` (or
`SelectedSignature::visit_key_info_candidates`) visits it for an authenticated Signature, in
document order, as core verification parsed and materialized it under the operation's policy,
budgets and provider. Nothing is parsed again and nothing is trusted: a candidate is evidence,
never an anchor, and the receipt above is what tells which key verified.

Each `KeyInfoCandidate` carries its `KeyInfoMaterial`:

- `Certificate`: DER from an `X509Certificate`, or from a raw certificate `RetrievalMethod`.
- `SubjectPublicKeyInfo`: DER from `dsig11:DEREncodedKeyValue`.
- `KeyValue`: the parsed public parameters, including ones no supported algorithm can use.
- `Unmaterialized`: a `RetrievalMethod` verification did not read, because its type is not
  materialized or the caller supplied no resource for it.

and its `KeyInfoOrigin`: `Element` names the material's own element (each certificate its
`X509Certificate`, also when a same-document `KeyInfoReference` or `X509Data` `RetrievalMethod`
led to it); `Retrieved` names the `KeyInfoReference` or `RetrievalMethod` that read the material
from a caller-supplied resource, which has no element in this document. A `RetrievalMethod` that
an external `KeyInfo` left unread is still a candidate, attributed to the reference that read that
`KeyInfo`; these follow the document-order candidates. `KeyName` offers no material and is not a
candidate.

The call returns a `KeyInfoReading`: `Read` when every offered material was visited, `Absent` when
the Signature has no `KeyInfo`, and `NotRead` when the key came from the caller, a resolver that
ignores document hints, or a recipient mechanism, so verification never consulted `KeyInfo`. An
empty visit therefore never stands for an unreadable `KeyInfo`. A Signature that did not
authenticate is not selectable and offers no candidates.

Scoped verification keeps the material by moving the parsed buffers into the session and reserving
their capacity on its account, without copying; the reservation ends with the session, and
collecting verification retains nothing. Each visit charges the supplied query `Work`.

### Comparing a written entry with a certificate

`VerifiedSession::compare_key_info_entry_in(signature, entry, certificate, work)` answers what one
written entry of an authenticated Signature's `KeyInfo` says about a `structured_pkix::Certificate`
the caller already read, from the value verification read: no second parse of the document or of
the certificate, and no lookup. `entry` is a child of one of its
`X509Data` elements, or its `KeyValue` or `dsig11:DEREncodedKeyValue` element. The
`KeyInfoEntryComparison` is:

- `Matches` or `Mismatch`: `X509Certificate` against the identical certificate; `X509SKI` against
  its subject key identifier extension; `X509SubjectName` against its subject and
  `X509IssuerSerial` against its issuer and serial number, in the operation's
  `XmlInputPolicy::x509_name_syntax`; `dsig11:X509Digest` against the digest of its encoding; a key
  value against its public key, which the operation's provider relates so that two encodings of
  one key match ([XMLDSig 1.1 section 4.5.4](https://www.w3.org/TR/xmldsig-core1/#sec-X509Data)).
- `Unchecked`: the value cannot be compared, never a mismatch: a selector its syntax does not
  read, a digest method the provider does not support, an `X509SKI` against a certificate without
  that extension, a key the provider cannot relate, or any node inside a `KeyInfo` verification
  did not read because the key came from the caller, a resolver that ignores document hints or a
  recipient mechanism.
- `Unrelated`: the entry names no certificate or key: an `X509CRL`, an extension element, an empty
  value `EmptyX509Values::Ignore` did not read, or a `RetrievalMethod` verification did not read.

Scoped verification retains each `X509Data` entry of the document with the element the parser read
it from, under the same reservation as the candidates. Entries read from a caller-supplied resource
have no element in the document and are not compared. `work` pays for everything the comparison
does, each step admitted before it runs: selecting the Signature, finding the entry, reading names,
converting a key value and comparing. A written name is read within the operation's
`ResourcePolicy::max_x509_work`; every step that reads or compares the certificate's data also
stays within the work ceiling of the parser that read the certificate. A spent allowance is
returned as the query's or that parser's resource error, never as an answer. A node outside the Signature's `KeyInfo` is refused as
an invalid request.

## RSA-PSS Parameters

The nine fixed RSA-PSS methods use MGF1 with the signature digest and a salt of that digest's
width. `SignatureAlgorithm::RsaPss(RsaPssParameters)` represents the parameterized method from
[RFC 9231 section 2.3.9](https://www.rfc-editor.org/rfc/rfc9231.html#section-2.3.9), with independent
`digest`, `mgf_digest`, and exact `salt_len`. The builder emits `RSAPSSParams`; template signing
and verification parse the same typed parameters.

An omitted digest defaults to SHA-256. An omitted MGF uses the signature digest; an explicit
MGF1 element without its digest uses SHA-256. An omitted salt length uses the signature digest's
width. Only trailer field 1 is supported. Parsing rejects duplicate, reordered, unknown, or
malformed parameters, and salt lengths outside the nonnegative `xs:int` range. Key preflight
rejects salts that cannot fit the RSA encoded message before signing work.

SHA-1 in either the message digest or MGF requires explicit legacy permission for the exact
signature method, or an explicit `KeyTrustPolicy::parameterized_rsa_pss` family permission.
`RsaPssPermission::AllSupported` in the signing or verification policy grants the parameterized
family without enumerating salt lengths; verification retains the independent legacy trust gate.
All family permissions default to `ExactOnly`. The compatibility CLI sets both permissions before
reading input, never deriving policy from a document's parameters.
An `id-RSASSA-PSS` public key also enforces its hash, MGF, minimum salt length,
and trailer restrictions; an unrestricted RSA key does not add those restrictions.

`RustCrypto` supports independent hashes and exact salts. Other providers expose only their native
capabilities, with no fallback; see [provider capabilities](crypto-providers.md). The narrow
[local RSA-PSS adaptation](rsa-pss-patch.md) retains the existing RSA arithmetic, blinding, and
fault checks. Tests cover every vendored xmlsec1 RSA-PSS fixture, reciprocal signing, restricted
keys, malformed encodings, mixed hashes, and salt/modulus boundaries.
Saved OpenSSL vectors run without external programs; set `OPENSSL_BIN` to additionally require
live reciprocal OpenSSL checks. A configured but unavailable oracle fails the test. CI enables it.
