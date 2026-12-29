# XML Encryption

Enable the `xmlenc` feature for AES-CBC/GCM content encryption and decryption, RSA-OAEP key
transport, AES Key Wrap, multiple recipients, and Element/Content document replacement.

Encryption and decryption compile explicit operation plans that order document parsing,
key resolution, provider dispatch, evidence finalization, and optional mutation. The
operation context owns the immutable policy, stable document identity/generation, XML
parse-work and key-candidate budgets, and deterministic decision state. All recipient
retries consume that single context; a successful provider call is not reported as an
accepted operation until output validation succeeds, and document replacement remains
the terminal graph node. Failed candidates or replacement validation leave an owned
document and its generation unchanged.
Dependency and resource checks run before the closure that performs each phase. A
controlled replacement must start at the context's expected generation, commit exactly
one new generation, and advance that expectation before any later node can execute;
stale or foreign document state is therefore rejected before mutation work begins.
Compiled graph failures are reported as `XmlEncError::OperationPlan`; malformed `XMLEnc`
element order or namespaces remain `XmlEncError::InvalidStructure`.

## Experimental ML-KEM

With `experimental-pq`, `EncryptedDataBuilder::encapsulation_key` establishes
a fresh content key for an explicitly supplied recipient. Grant the exact
ML-KEM parameter set through the operation's `KeyEstablishmentPolicy`.
The key travels in an `EncryptedKey` whose `EncryptionMethod` names
`http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `-768` or `-1024` and whose
`CipherValue` holds the FIPS 203 ciphertext, as draft-eastlake-rfc9231bis-xmlsec-uris
section 3.6.9 and upstream libxmlsec1 define it; the first octets of the 32-byte
shared secret that the content algorithm needs are its key, as upstream does. The
draft identifiers may still change. The `EncapsulationMechanism` element and
`http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#` identifiers of libxmlsec1
1.3.13 are no longer read. Such an `EncryptedKey` takes no `EncryptionMethod`
parameters, and its optional `KeyInfo` names the recipient key; a `ReferenceList`
or `CarriedKeyName` in it is refused because this transport does not process it.
A same-document `RetrievalMethod` may name such an `EncryptedKey`, which is then
decapsulated as a direct `KeyInfo` child is; a transformed or external reference
to one is refused while parsing. It is not a wrapped recipient and does not count
toward the recipient limit; the key-source and cipher-value budgets bound it.
`direct_key_name` names only the outer content key, not the recipient key
inside that `EncryptedKey`; an explicit recipient is supplied by the caller.
`EncapsulationDecryptor::new` borrows a private recipient handle;
`EncapsulationDecryptor::provider_key` owns an imported handle.
`KeyInventory::decryption_resolver_with_provider` selects these keys by their
actual PKCS#8 identity rather than treating them as RSA transport keys.
The resolver also supports a mechanism supplying a nested AES Key Wrap KEK.
The CLI decrypts this form but rejects nested KEM encryption templates before
encryption; it must not preserve an unexecuted mechanism while wrapping with an
ordinary AES key. CLI KEM encryption uses a content-key mechanism instead.
`inspect_encrypted_data_node_with_context` retains an immutable descriptor graph
and exposes the sole applicable KEM recipient using decryption's `DataReference`,
`CarriedKeyName` and nested `KeyReference` predicates. The inspection holds no key, so
the recipient it reports is not the list of what decryption can try. Under
`ReferenceListAssociation::Preferred` a recipient the lists exclude is selected only when the
lists allow no KEM recipient at its level; a caller that may hold the key of the excluded one
decrypts through a resolver that can offer both. A key source of another kind beside it, or a
missing `CarriedKeyName`, does not hide it, because the holder of a KEM key reaches it. A
caller that holds a key of another kind uses that key instead of the selected recipient. When
`requires_document_context()` is false, its `data()` can be reused by `decrypt_data`
without decoding recipient ciphertexts again. Otherwise decrypt the original XML
with the same ID registrations to preserve association and `CipherReference`
semantics. References inside the mechanism's own `KeyInfo` are expanded before
recipient-name selection, with the same ID registrations, ancestry checks and
operation-wide parsing allowances. Policy-permitted external `KeyInfoReference`
targets come only from `DecryptContext::external_resources`, including fragments
and relative chains; no implicit I/O occurs. They use `uris.key_info_references`,
not `uris.retrieval_methods`, and must resolve to a `ds:KeyInfo` element as required
by [XMLDSig 1.1 §4.5.10](https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-KeyInfoReference).
`inspect_encrypted_data_template_node_with_context` additionally retains borrowed
original `CipherValue` targets, so a frontend can update a referenced mechanism
without inserting an inline duplicate or replacing the surrounding reference.

The content key is derived as in libxmlsec1 1.3.14: the consuming cipher takes the first 16, 24, or 32 secret octets directly,
without a KDF. This is not a W3C standardized ML-KEM binding. Ciphertext framing,
algorithm permission, provider ownership, candidate counts, and cumulative
key-establishment limits are enforced before cryptographic dispatch.
KEM establishes recipient confidentiality, not sender identity; use AES-GCM
for authenticated content and a separate signature for sender authentication.

Direct KEM-to-CBC content is denied by default, independently of algorithm
permission. `key_establishment.kem_content_authentication` must explicitly be
`KemContentAuthentication::ExternalAuthenticated` to enable compatibility with
the donor's CBC vectors. The `XmlSecCompatible` profile's inbound ceiling
grants it together with the three ML-KEM parameter sets, as libxmlsec1 decrypts
such content; a restricting layer that sets `RequireAuthenticatedCipher` takes
it back, and no other profile admits KEM. The caller must authenticate the complete encrypted
input before decryption and bind external integrity protection of generated
ciphertext to its encryption key (`XMLEnc` 1.1 §6.1.1). This grant
does not validate that authentication: CBC padding can succeed for an ML-KEM
implicit-rejection secret and must never be treated as ciphertext validity.
FIPS 203 §6.3 forbids returning the rejection flag; this default is a product
security policy, not a normative prohibition of CBC. KEM-to-GCM and nested
KEM-to-AES-Key-Wrap remain available without this exception.

## Direct-Key Encryption

`EncryptedDataBuilder` can encrypt opaque bytes, one XML element, an XML content fragment, or a
selected element in a complete document. This direct-key example creates an `EncryptedData`
fragment and verifies it through the reciprocal decrypt path:

```rust
use xml_sec::xmlenc::{
    DataEncryptionAlgorithm, DecryptedContent, EncryptedDataBuilder,
    SymmetricKeyDecryptor, decrypt,
};

fn example() -> Result<(), Box<dyn std::error::Error>> {
    let key = [0x42_u8; 16];
    let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(key)
        .direct_key_name("application-content-key")
        .encrypt_xml("<secret>value</secret>")?;

    let decrypted = decrypt(
        &encrypted.encrypted_data_xml,
        &SymmetricKeyDecryptor::new(key),
    )?;
    assert_eq!(
        decrypted.output,
        DecryptedContent::Xml("<secret>value</secret>".into()),
    );
    // Both operations audit the same content algorithm decision.
    assert_eq!(decrypted.policy.decisions, encrypted.policy.decisions);
    Ok(())
}
```

For embedded decryption, `DecryptContext::id_attributes` accepts the same immutable global or
element-scoped `IdAttributeRegistration` request context as `XMLDSig`. Element scope can match a
local name in any namespace or one exact expanded name. It affects only operation start-node
lookup; policy remains a separate compiled snapshot.

For recipient transport, add one or more `EncryptionRecipient::rsa_oaep` entries with recipient
public keys, or use `recipient_aes_kw` with a shared KEK. `EncryptedDataBuilder` obtains each fresh
content key through `CryptoProvider::fill_random` and wraps it once per recipient. The default
`RustCryptoProvider` uses the operating-system RNG; `.provider(...)` can replace that behavior
together with the cryptographic primitives. The crate's secure RSA-OAEP default is
SHA-256/MGF1-SHA-256 and generated recipients serialize those choices explicitly. When consuming
templates or encrypted input, both RSA-OAEP URIs default an omitted `ds:DigestMethod` and
`xenc11:MGF` to SHA-1/MGF1-SHA-1. libxmlsec1 1.3.14 also accepts an explicit `XMLEnc` 1.1
`xenc11:MGF` child under the legacy `rsa-oaep-mgf1p` URI; `xml-sec` parses, executes, and preserves
that interoperable form. Serializing the legacy URI omits only a default MGF1-SHA1 choice and emits
the child for every non-default MGF.
`recipient_key_transport` accepts an opaque `KeyTransportKey` for provider-owned public keys;
the RSA convenience constructor wraps a `RustCrypto` key into the same contract. The handle exposes
only normalized public modulus/exponent metadata required by encryption policy and framing checks.
On decryption, `PrivateKeyDecryptor::provider_key` accepts an opaque `KeyRecoveryKey`; private key
material never enters XML orchestration. Exact modulus bit length and public exponent
metadata enforce `DecryptionPolicy::rsa_keys` before recovery, including agreement
between the mathematical modulus width and ciphertext width, without copying the modulus.
Capability checks receive complete OAEP digest, MGF, and
label parameters. Key transport and key recovery are independent capabilities, so a private-key
provider can advertise recovery without public-key wrapping support. An unsupported provider fails
without invoking the key or falling back.
`validate_key_transport_recipient` gives provider-owned key registries the same policy preflight;
the existing `validate_rsa_recipient_key` remains the `RustCrypto` convenience form.
`EncryptionPolicy::rsa_keys` validates every recipient modulus and exponent before provider
dispatch. New output defaults to 2048-8192-bit RSA keys; callers can explicitly tighten or relax
the minimum for a deployment profile, but cannot exceed the implementation ceiling.
Decryption uses the same default range through `DecryptionPolicy::rsa_keys`.
A caller can explicitly lower its minimum for legacy input; this is application
security policy, not an `XMLEnc` validity constraint. RSA resolver wrappers must forward
the operation snapshot through `resolve_key_candidates_with_policy`; the standalone
`resolve_key` API uses the default policy.
The trait's default policy-aware method resolves only direct content keys. It
returns `KeyNotFound` for recipient keys before invoking legacy resolution:
already-recovered AES bytes cannot establish the RSA source's policy compliance.
Custom recipient resolvers must override that method, enforce the supplied
snapshot before recovery, and charge the shared candidate budget. The built-in
RSA and AES-KW resolvers provide explicit policy-aware implementations.
Encryption preflight also applies the operation-wide `ResourcePolicy::max_key_candidates` limit
before inspecting or dispatching any configured key: a direct content key consumes one candidate,
while recipient mode consumes one candidate per independently wrapped recipient. The separate
`max_encryption_recipients` ceiling still applies, so the tighter of the two limits wins.
`validate_rsa_recipient_key` exposes that same preflight to ordered key registries, allowing them
to skip policy-invalid candidates before committing to one without duplicating policy limits.
AES-KW configuration similarly validates the KEK size fixed by its algorithm URI before provider
dispatch, so custom providers cannot reinterpret `kw-aes128` with a 256-bit KEK or `kw-aes256`
with a 128-bit KEK. A custom provider's wrapped-key output must contain the complete RFC 3394 value,
which is exactly eight bytes longer than the content key; the facade validates that framing before
serializing `EncryptedKey`.
The same `EncryptionMethod` structural validation applies to parsed XML and caller-constructed
typed values: an explicit `xenc11:MGF` is valid with either RSA-OAEP URI and rejected on non-OAEP
methods. Every supplied `KeySize` must be positive; fixed-width AES methods additionally require it
to match the selected algorithm.

`encrypt_document` selects the root or an element by `Id`, `ID`, or `id`, then replaces either
the complete element or only its child content according to `EncryptedDataType`. See
`examples/encrypt.rs` for RSA-OAEP document encryption.

## Decryption

Parse once and retain the caller-owned encrypted model when a resolver must be configured before
decryption:

```rust
use xml_sec::xmlenc::{
    DecryptedContent, SymmetricKeyDecryptor, decrypt_data, parse_encrypted_data,
};

fn example(encrypted_xml: &str) -> Result<(), Box<dyn std::error::Error>> {
    let encrypted = parse_encrypted_data(encrypted_xml)?;
    let resolver = SymmetricKeyDecryptor::new([0_u8; 16]);
    let plaintext = decrypt_data(&encrypted, &resolver)?;

    match plaintext.output {
        DecryptedContent::Xml(xml) => println!("{xml}"),
        DecryptedContent::Bytes(bytes) => println!("{} plaintext bytes", bytes.len()),
    }
    Ok(())
}
```

Callers that already parsed a containing XML document can use
`parse_encrypted_data_node_with_policy` on the backend-neutral `xml_sec::Node`. Encryption frontends
that inspect caller-owned templates use `parse_encrypted_data_template_node_with_policy`, which
applies the same complete structure and metadata limits but permits empty `CipherValue`
placeholders. Both node-oriented APIs avoid serializing a subtree and losing namespace declarations
inherited from its ancestors. Their `_and_backend` variants retain an explicitly selected compiled
backend while revalidating the containing document; the shorter entry points use the build default.

`PrivateKeyDecryptor` unwraps embedded RSA-OAEP `EncryptedKey` values and `KekDecryptor`
unwraps AES-KW values. With `legacy-algorithms`, these resolvers additionally support parameterless
RSA PKCS#1 v1.5 transport, AES-192 key wrap, and RFC 3217 `TripleDES` key wrap.
`CipherReference` uses caller-supplied resource bytes and the bounded `XMLDSig`
transform engine, retaining original-node namespaces, XML Base and `XPath`
`here()` context. URI and transform permissions come from `DecryptionPolicy`;
there is no implicit filesystem or network loading. Same-document
`RetrievalMethod` and `KeyInfoReference` retain detached key origins, reject
cycles and ambiguous IDs, and share the nested key-indirection budget.
`RetrievalMethod` can also process caller-owned external resources and its
`ds:Transforms`, including encoded or non-UTF-8 key documents. External key
documents retain their resource URI as the base for relative `CipherReference`
resolution. Parsing and transform budgets are shared across these documents;
each selected resource joins the same execution graph before processing.
`DecryptContext::needed_resources` lists the external resources decrypting an
`EncryptedData` reads that the caller has not supplied: its `CipherReference`,
those of the `EncryptedKey`s the resolver consults, and the key documents their
`RetrievalMethod`s and `KeyInfoReference`s name, under the same XML Base
resolution and policy as decryption. A resource inside a supplied key document
is attributed to the retrieval that reached it and listed by the next call.
Containing syntax, identifiers and content-algorithm policy are checked before
key retrieval. Repeated key references charge each retained `CipherValue` copy
against the operation's aggregate allowance, before allocation.
Detached encrypted keys can also be associated through `CarriedKeyName` or
`ReferenceList/DataReference`; detached derived-key descriptors use
`DerivedKeyName` or the same references. Detached intermediate KEKs use
`ReferenceList/KeyReference`. Key names retain significant whitespace.
XML operations resolve these associations against the original document's ID
index, including caller-registered attributes and ambiguity checks, rather than
comparing only the unqualified `Id` field. Typed-only `decrypt_data` requests
have no source DOM and can compare references only with their explicit `Id`.
Derived-key retrieval accepts the canonical `http://www.w3.org/2009/xmlenc11#DerivedKey`
identifier from `XMLEnc` 1.1 §3.5.2 and the `http://www.w3.org/2001/04/xmlenc#DerivedKey`
spelling printed in §3.5.3 as an interoperability alias. Both require an
`xenc11:DerivedKey` target, also after retrieval transforms.
Agreement roles support DH public values with optional complete domain parameters;
the application still supplies trusted private keys. Role metadata and embedded
public keys share the operation's metadata and candidate limits, and role parsing
uses the selected crypto provider rather than silently selecting another engine.
Encryption plaintext,
recipient counts, and the complete serialized `EncryptedData` fragment are bounded. Decryption
applies the same aggregate recipient ceiling while parsing, bounds each retained identifier,
algorithm URI, key name, OAEP label, and reference URI, and rechecks caller-constructed
`EncryptedData` before decoding or key resolution.

## Documents Read in One Pass

`EncryptedDataBuilder::encrypt_streamed` and `DecryptContext::decrypt_streamed` change one part of a
document without building its tree. The result is the one `encrypt_document` and `decrypt_document`
give, and all other bytes of the document stay as they are. The backend and encoding they need, the
ways to output the document and the second reading of a source are those of
[signatures](xmldsig.md#documents-read-in-one-pass).

- Encryption encrypts the element or its content while it is read. `StreamedOutput::Staged` takes
  the ciphertext at once; `Observed` and `Edit` hold it, within `max_streamed_prefix_bytes`. The
  provider has to support `ProviderCapability::IncrementalEncryption`, which the default one does for
  every algorithm it encrypts with; another one is refused by name before the document is read.
- Decryption reads the document to its end before it asks for a key, so an `EncryptedKey` may stand
  anywhere in it. The ciphertext and what follows it in the document are held in memory, within the
  same limit; the source is never read again, whatever the policy permits. No plaintext leaves the
  operation, not even into a staged draft, before all of it was decrypted, authenticated where the
  algorithm does that, and accepted as XML. `Observed` gets nothing at all before that. `Staged` takes
  the unchanged bytes that precede the encrypted data while they are read, so a refused operation
  leaves them in the draft, which the application discards.
- `DecryptContext::decrypt_streamed_with_storage` keeps the ciphertext, the plaintext and what
  follows them in three stores of the caller, such as temporary files, so none of them has to fit in
  memory. The stores need no protection: what they get is encrypted and authenticated with keys that
  exist for this operation only, and `max_decryption_storage_bytes` of the policy limits it. What
  they held before is dropped first. The release of the plaintext stays all or nothing: none of it is
  written to the output before the ciphertext was authenticated, where the algorithm does that, the
  plaintext accepted as XML and the limits of the policy found to suffice for writing it. A store
  that changes or fails after that ends the operation like a failing sink. The provider has to support
  `ProviderCapability::IncrementalDecryption`, and an opaque content key is refused, as its octets
  never leave the provider.
- A `CipherReference` to a part of the document, or with other transforms than one Base64, and
  `KeyInfo` that refers to parts of the document other than encrypted keys are refused with the
  reason.

The document that is made keeps the limits on the form of a streamed document as well: its length,
its tags, its depth and its namespace bindings, and the encrypted data inside the tags around it
together with the keys that stand elsewhere. So the form of a document that a policy lets be
encrypted in one pass does not keep the same policy from decrypting it in one.

All keep `max_encryption_plaintext_bytes`. Encryption, and decryption with storage, take more than
the default 12 MiB minus 32 bytes when the policy raises the field; what is held whole, in any
operation, stays below that. The plaintext of a `StreamedEdit` counts as the document encodes it.

Raise the field for encryption only when the recipients can read the result. With this library a
longer plaintext is decrypted by `decrypt_streamed_with_storage` alone, into a `Staged` or `Observed`
output, under a policy that raises the field as well, by a provider that supports
`ProviderCapability::IncrementalDecryption` and gives out the content key, and with room in the
stores. An `Edit` output is refused, because a `StreamedEdit` holds the plaintext whole.
`decrypt_document`, `decrypt_streamed` and earlier releases refuse a longer plaintext for any output.
Lowering the field later does not change documents that were already made.

## Optional Compatibility Mechanisms

The `legacy-algorithms` feature compiles AES-192-CBC/GCM, TripleDES-CBC, AES-192-KW,
`TripleDES` CMS wrap, and RSA-1.5 transport. Compilation is not permission: explicitly put each
required method into `EncryptionPolicy` and `DecryptionPolicy`'s `data_algorithms`,
`key_wrap_algorithms`, or `key_transport_algorithms` allowlist. Default operations reject all of
these optional methods. AES-192 is included for compatibility completeness, not because its key
size is cryptographically weak. `TripleDES` and RSA-1.5 should be restricted to required legacy
integrations; prefer authenticated AES-GCM and RSA-OAEP for new output.

Use `EncryptionRecipient::rsa_pkcs1v15` (or `provider_pkcs1v15`) for RSA-1.5, not
`rsa_oaep` with altered parameters. `XMLEnc` 1.1 §5.5.1 defines no OAEP children for this method;
the parser rejects them. Invalid padding yields a substitute key derived from the private key and
the ciphertext, the same on every replay of one ciphertext. No operation, the byte-returning
resolver APIs included, can tell it from a recovered key: the work done with the key decides every
outcome. Content decrypted under a substitute may therefore pass CBC padding and return
unauthenticated bytes, as under any wrong key (`XMLEnc` 1.1 §6.1.2); use CBC only with a separately
authenticated boundary. See [the RSA recovery adaptation](rsa-recovery-patch.md).
`TripleDES` wrapping follows RFC 3217 §§2–3, including its SHA-1 checksum and fixed outer IV;
it does not reinterpret arbitrary AES key bytes as DES parity-normalized bytes.
`SymmetricKeyDecryptor::new` and `KekDecryptor::new` bind keys to AES, irrespective of length. For `TripleDES`, explicitly
use `with_kind(key, SymmetricKeyKind::Des)`; the family is trusted request input, never inferred
from an untrusted algorithm URI. Borrowed KEKs use `KekDecryptor::borrowed_with_kind` to retain
the same family boundary without copying key material. Both families may supply CLI KEKs through `--aes-key:name`,
`--des-key:name`, or symmetric `--keys-file` entries when the template contains a corresponding
key-wrap method. Key names identify the wrapping recipient, not the generated content key, wherever
its `EncryptedKey` stands: in the data, behind a `KeyInfoReference` or `RetrievalMethod`, beside the
data with a `ReferenceList` naming it, or inside another `EncryptedKey`. `RequestedSymmetricKeys`
gives an application the same names before it loads any key, and reads no ciphertext for them. Its
`has_wrapped_key` says that the content key comes wrapped: the CLI then uses a supplied symmetric key
directly on the data only when the data names its content key, also when the wrapped key's own source
supplies the wrapping key.
That typed-input check validates the top-level content `EncryptionMethod` and every embedded key
method before resolver dispatch, and bounds both encoded and projected decoded `CipherValue`
sizes. Callers therefore cannot bypass parser structural or allocation limits by constructing the
public model directly.

For multiple recipients, `DecryptContext` validates transport, wrap, digest, and MGF policy as
each `EncryptedKey` becomes a resolver candidate. A malformed or disallowed key for another
recipient therefore cannot suppress a later matching candidate. A resolver that supplies a direct
symmetric key remains authoritative and does not consult unrelated embedded key hints.
The operation shares one `KeyCandidateBudget` across the direct lookup and every recipient;
custom `DecryptionKeyResolver` implementations must charge it before each lookup or unwrap attempt.
The context additionally accounts for returned candidates, so a resolver cannot multiply work by
resetting a per-recipient allowance. Candidate-local lookup or unwrap failures may be recorded while
later recipients are tried, but any policy violation returned by
`DecryptionKeyResolver::resolve_key_candidates` is terminal for the complete operation. Resolution
does not continue after a resolver rejects resource bounds, key trust, or any other compiled-policy
requirement. Explicit
`ReferenceList/DataReference` and `CarriedKeyName`
metadata restricts an embedded key to the referenced `EncryptedData` or matching `ds:KeyName`.
Association metadata may be omitted, but an explicit contradiction is skipped rather than tried.
A `ReferenceList` that names only keys excludes data, and one that names only data excludes keys.
`DecryptionPolicy::reference_list_association` relaxes that for the `ReferenceList` of an
`EncryptedKey` or `DerivedKey` alone. `Required`, the default, holds a key to its list, as XML
Encryption 1.1 sections 3.5.1, 3.5.2 and 3.6 define it: the objects encrypted under the key.
`Preferred`, which the `XmlSecCompatible` profile and the `xmlsec1` command select because
libxmlsec1 skips the list, uses a key whose list names only other objects when no key source the
lists allow yields a key, or when none of the keys they yield decrypts authenticated content,
whether it fails to authenticate it or its provider cannot run it; at a
nested key-wrap level, when none of them unwraps the key. A listed RSA PKCS#1 v1.5 or ML-KEM
recipient of another party yields a wrong key rather than an error, and only the content shows it.
For AES-CBC content, which cannot, no such key is tried once the lists allow one: the choice
between the two would be ambiguous. When no key decrypts, the error is that of the source the lists
allow, unless that was only that no key is held for it. The order covers the key sources offered to
the operation: under `Preferred` the C library offers one key, from the first `KeyInfo` child that
yields one, and reads no later child, listed or not. libxmlsec1 does the same, and reading a later
listed child first would refuse content encrypted under the first key, which libxmlsec1 decrypts.
Under `Required` the C library passes over the key of an `EncryptedKey` or `DerivedKey` whose
`ReferenceList` does not name the `EncryptedData` or wrapped key being decrypted, or that the policy
did not let be read, so its list is unknown, and goes on to the next child. A caller that recovers keys itself applies the same rule
with `ReferenceList::binding_key_source` and `ReferenceList::admits`, given the ID attributes its
decryption registers.
`CarriedKeyName` binds under both values.
Wrong-width symmetric candidates are discarded before AES-CBC ambiguity checks because they cannot
reach the selected primitive.
Unknown key transport and wrap URIs fail closed before an application resolver is invoked.

AES-CBC framing is bounded before decryption and the exact plaintext bound is checked again after
padding removal. Invalid padding is reported only as `XmlEncError::InvalidPadding`; neither the
provider error nor the public error exposes the final decrypted octet or derived padding length.
Successful custom-provider output is also checked against the wire-derived contract: AES-GCM has
one exact plaintext length, while AES-CBC output must fit the range permitted by one padding block.
That uniform diagnostic does not authenticate CBC or remove the success-versus-failure signal.
Applications processing attacker-controlled ciphertext must authenticate the enclosing protocol
before acting on plaintext, or exclude AES-CBC with `DecryptionPolicy::data_algorithms` and use
AES-GCM.

Use `decrypt_document` to replace one typed `EncryptedData` in a complete XML string. Pass its
`Id` when the document contains multiple encrypted regions. The compiled decryption policy checks
the shared `ResourcePolicy::max_xml_document_bytes` ceiling before DOM allocation and applies its
XML node, depth and namespace-binding ceilings to the initial document and every replacement
generation. A refusal comes before the node that exceeds them is stored: an xmloxide parse of an
input that contains no `<!DOCTYPE` text checks them as it reads, and any other parse passes one
strict lexical scan first, which also charges recursive internal-entity replacement traversal to
cumulative XML parse work.
`encrypt_owned_document` and
`decrypt_owned_document` reuse the retained parsed view, validate replacement XML in the parent
namespace context, and invalidate prior node identities after a successful mutation. String APIs
remain adapters over this boundary. `ResourcePolicy::max_xml_parse_work_bytes` is cumulative across
the initial document, generated or decrypted fragment validation, committed generations, and all
key-candidate retries, so nested helpers cannot reset parser work. Policy-aware
`XmlDocument` byte parsing also charges the source-byte decoding pass before encoding
validation or transcoding. Use
`XmlDocument::parse_with_policy(xml, &encryption_or_decryption_policy)` when constructing a retained
document with non-default XML rules; this derives parsing directly from the operation's immutable
policy snapshot. The projected output byte length is checked before constructing
the replacement, and expanded decryption plaintext is parsed against the operation's projected
node and depth ceilings before any generation is committed. Owned entry points also revalidate parse
provenance, preventing a document that required internal DTD support from crossing into a stricter
operation context. DTD parsing remains disabled by
default; legacy documents that need an internal DTD can opt in only through
`DecryptionPolicy::xml.allow_internal_dtd`. The API never installs an external entity resolver.

`encrypt_document` also checks the exact projected document byte length and XML node count after
cipher framing, base64, and `EncryptedData` serialization but before allocating the replacement
document. Element replacement subtracts the complete selected subtree; Content replacement
retains its selected element and subtracts only its descendants. This keeps generated Element and
Content output within the same document policy accepted by reciprocal decryption.
