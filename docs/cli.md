# Native `xmlsec1` CLI

The workspace ships a pure-Rust `xmlsec1` binary for applications and test
harnesses that use libxmlsec1 through its process interface. It delegates XML
Security operations to the same `xml-sec` policy and provider pipelines as the
library; it does not bind to libxml2, OpenSSL, or the libxmlsec1 C ABI.

See the [migration guide](migration-libxmlsec1.md) for tier-specific adoption,
and the [deployment runbook](deployment.md) before using compatibility permissions.

```sh
cargo install --git https://github.com/structured-world/xml-sec xml-sec-cli
xmlsec1 version
xmlsec1 list-transforms
xmlsec1 list-key-data
```

For a local checkout use `cargo install --path tools/xmlsec1` or
`cargo run -p xml-sec-cli --bin xmlsec1 -- version`. The core package no longer
contains the binary; the command name and donor operation grammar are unchanged.

## Explicit Policy Configuration

The native extension `xmlsec1 policy` compiles trusted, caller-selected TOML
without discovering files, loading keys or selecting a profile from XML:

```sh
xmlsec1 policy check --file policy.toml --profile tenant
xmlsec1 policy show-effective --file policy.toml --profile tenant
xmlsec1 policy diff --file old.toml --profile tenant \
  --other-file new.toml --other-profile tenant
```

`--crypto` selects the same engine used for capability admission. The flags
`--external-resources` and `--target-evidence` assert application integration
contracts, not resource discovery or trust. See [the schema](policy-configuration.md).
These operator commands do not implicitly change subsequent sign/verify commands.

## Commands

The binary recognizes libxmlsec1's command names and leading-dash aliases for
`sign`, `verify`, `encrypt`, `decrypt`, `keys`, `list-transforms`,
`check-transforms`, `list-key-data`, `check-key-data`, `help`, `help-all`, and
`version`. Command-specific help uses the donor's `help-<command>` grammar, such
as `help-sign`, `help-verify`, `help-encrypt`, and `help-keys`.
Successful operations exit `0`. Invalid arguments, unavailable capabilities,
policy violations, invalid signatures, decryption failures, and I/O errors all
exit `1`; the current CLI does not assign category-specific failure statuses.
Commands absent from libxmlsec1's surface are not advertised;
historical `sign-tmpl` spellings are rejected instead of being routed to `sign`
without template-generation semantics.

`--print-debug` emits donor-style text context diagnostics, while
`--print-xml-debug` emits a well-formed operation context. Signing and
verification use `SignatureContext` and `VerificationContext`; encryption and
decryption use `DataEncryptionContext` and `DataDecryptionContext`. With
other commands both options are recognized but rejected as inapplicable rather
than being silently ignored. When `--output` applies, the transformed payload
is written to the requested file and
diagnostics remain on stdout. Verification diagnostics retain donor
`OK`/`FAILED` status and failure-reason vocabulary and are emitted for invalid
signatures before the command returns its required non-zero status.
Without `--output`, signing, encryption, and decryption preserve libxmlsec1's
stdout ordering: the transformed payload is followed by requested diagnostics
on the same stream. Select `--output` whenever a downstream process requires a
standalone XML or binary payload while diagnostics are enabled.
Verification produces status and diagnostics rather than a transformed
document. `verify --output` therefore fails with a command-specific "not
applicable" diagnostic instead of reporting generic malformed syntax.
Signing processes direct `<Object>/<Manifest>` references before computing
`SignedInfo`, matching libxmlsec1 and preventing a SignedInfo digest from
becoming stale after Manifest mutation. Nested dependencies are filled from
leaves to dependants using the effective XPath/XPath Filter 2.0 node-set, and
real cycles fail before output. Verification follows valid structure-preserving
Manifest references recursively, so every authenticated nested Manifest reports
its own reference results. `--ignore-manifests`
disables that work for both DSig commands and leaves signing-template Manifest
values untouched. It does not disable dependency validation among `SignedInfo`
references or against the `SignatureValue` that signing will populate last.
XML file and `--xml-data` inputs accept XML 1.0 UTF-8 plus BOM-marked UTF-16 or
BOM-less UTF-16LE/UTF-16BE with a matching explicit declaration, with resource
limits charged against source bytes before decoding.
UTF-16 declarations are normalized to UTF-8 when the decoded document is
emitted through the Rust string-based signing or encryption pipelines.
Generic `UTF-16` declarations follow the required BOM; explicit `UTF-16LE` or
`UTF-16BE` declarations that contradict the BOM are rejected.
UTF-8 inputs likewise require an absent declaration or a case-insensitive
`UTF-8`/`UTF8` declaration; labels for a different byte encoding are rejected before
the document reaches signing, verification, or encryption processing.
`--print-crypto-library-errors` is accepted for donor argv compatibility. The
provider adapters expose no process-global OpenSSL error queue, so the flag
does not add a second diagnostic stream beyond the operation error already
reported by the CLI.
`--verbose` is accepted too: libxmlsec1's flag adds the detailed reason of a
failure to stderr, and the CLI always writes the detailed reason, with or
without it (the text is the CLI's own, not libxmlsec1's error records).
An option a command does not implement is refused with that command named,
including the donor options the CLI parses but implements nowhere yet; an
unknown or missing command fails after printing the usage on stdout.
PEM, DER, and PKCS#8 key and certificate options enforce the encoding and
container named by the selected option; the CLI does not guess another format
when decoding fails.

Capability checks and runtime dispatch use one registry. A transform or key-data
class absent from `list-*` is not silently substituted and causes `check-*` to
fail. The `xslt` transform is registered only in builds with `--features xslt`. XML parser selection is available on `sign`, `verify`, `encrypt`, and
`decrypt` through `--xml-backend xmloxide|roxmltree|differential`. The selected
backend is preserved through metadata discovery, recursive external XML,
transforms, mutation validation, and the complete operation pipeline. A thin
binary rejects an implementation that was not compiled; no parser fallback is
performed. Crypto backend selection is equally strict: `--crypto rustcrypto` and
`--crypto default` select the built-in provider. Builds with `aws-lc-fips` also
accept `--crypto aws-lc-fips`; unsupported or uncompiled engines never fall back
to RustCrypto. `list-*` and `check-*` filter cryptographic mechanisms by the
selected engine's capabilities, independently of policy permission. See
[provider mechanisms and FIPS boundaries](crypto-providers.md). The upstream runners pass `--crypto-config` for every
backend. RustCrypto accepts an absent or empty configuration directory because
it has no external backend configuration; a non-empty path is rejected rather
than ignored.

`help-all` enumerates every registered command and canonical option, including
which options accept `[:name]` and which consume a value. The listing is built
from the parser's option metadata, so it cannot advertise a syntax the parser
does not recognize. A `:<parameter>` suffix on flags or unrelated valued
options is rejected rather than silently activating the underlying option.
Native aliases from the same donor metadata are accepted, including
`--pubkey-cert`, `--binary`, and command-local `-h`.
The same metadata enforces option multiplicity: key, certificate, ID-attribute,
and key-generation options may repeat where libxmlsec1 marks them as
multi-value; repeating singleton output, provider, payload, selector, password,
or policy options is rejected even when canonical and alias spellings are mixed.
Only exact donor prefixes are accepted: canonical and long alias names use `--`,
while one-character aliases use `-`. The first standalone `--` explicitly ends
option parsing. The first positional argument also ends option parsing. After
either event, every later argument, including `--`, is positional even when it
begins with `-`.

### XMLDSig compatibility modes

`sign` and `verify` accept three explicit libxmlsec1 compatibility flags. They
are recognized but reported as inapplicable for other commands.

- `--rsa-pkcs1-allow-absent-digest-params` makes `verify` also accept an RSA
  PKCS#1 v1.5 signature whose `DigestInfo` omits the digest algorithm's
  parameters instead of encoding them as ASN.1 NULL, as some older
  implementations wrote it; the rest must be the exact encoding of the digest.
  The built-in RustCrypto backends check that form; `--crypto aws-lc-fips`
  verifies with the FIPS module alone and still refuses it, as libxmlsec1's
  backends other than OpenSSL do. `sign` accepts the flag and always writes
  the NULL parameters.
- `--enable-asn1-signatures-hack` emits and accepts ECDSA `SignatureValue` as
  canonical ASN.1 DER. Without it, ECDSA uses the XMLDSig fixed-width `r || s`
  representation and DER is rejected rather than auto-detected.
- `--enable-visa3d-hack` resolves a bare fragment by direct registered-ID
  lookup instead of constructing libxmlsec1's default `xpointer(id('...'))`
  expression. The default expression accepts registered non-NCName values such
  as numeric IDs, but not values containing a single quote; the compatibility
  flag handles those through direct lookup. Both paths retain barename node-set
  semantics and exclude comments; only an explicit `xpointer(id(...))` URI
  retains them. The flag does not register attributes or weaken duplicate-ID
  rejection; use `--add-id-attr` or `--id-attr` separately.

The flags compile into the same immutable typed policies used by the library.
They do not create parser-local exceptions or infer compatibility mode from
attacker-controlled XML.

## Examples

Sign an existing XMLDSig template and verify it with an explicit public key:

```sh
xmlsec1 sign --privkey-pem signing-key.pem --output signed.xml template.xml
xmlsec1 verify --pubkey-pem signing-key.pub.pem signed.xml
```

The binary is an explicit libxmlsec1 compatibility boundary: `sign` and
`verify` accept the implemented SHA-1 signature and digest methods used by
legacy donor documents. This opt-in is local to the CLI. Library callers retain
the secure defaults and must explicitly allow each legacy algorithm through
their immutable signing or verification policy.

Building with `--features legacy-algorithms` extends that explicit CLI compatibility policy to
MD5/RIPEMD-160 signatures and reference digests, AES-192, TripleDES, and RSA-1.5 transport.
Use `--deskey[:NAME] FILE` for a 24-byte TripleDES content key and `--aeskey[:NAME] FILE`
for AES; equal key lengths do not make these types interchangeable. For `kw-aes192` or
`kw-tripledes` recipient templates,
the corresponding symmetric option supplies a KEK, and its name matches the recipient's
`KeyName`, not the generated content key. Symmetric key-store entries work through the same
wrap/unwrap path. RSA-1.5 is selected by the
recipient template's method URI and cannot carry OAEP parameters. `list-transforms` reports only
mechanisms available through the selected provider. Library defaults remain unchanged, and
selecting `--crypto aws-lc-fips` never falls back for an unavailable compatibility method.

Certificate and CRL signatures independently use the CLI's explicit `AllSupported`
compatibility permission, including PQ methods when compiled. This does not grant trust:
verification still requires caller-supplied anchors, valid paths and provider capability.
Library callers keep classical-only certificate defaults or choose an exact typed allowlist.

Signing key options accept libxmlsec1's comma-separated certificate form,
`key.pem,leaf.pem,intermediate.pem,...`. Every certificate is structurally
validated, and the first certificate must contain the signing key. When the
template contains the optional direct `KeyInfo`
placeholder, the chain is embedded there in order under `X509Data`. An empty
`X509Data` child is populated in place, preserving sibling sources such as the
`KeyName` used to select the signing key. Placeholder attributes are preserved;
non-conflicting attributes emitted by the writer are added, while conflicting
expanded names fail closed. KeyInfo
materialization occurs before reference digest computation, so a template may
sign its populated `KeyInfo` by ID. Omitting `KeyInfo` leaves the signed output
without `KeyInfo`. Preserved RSA/EC `KeyValue`, `DEREncodedKeyValue`, and X.509
identity sources must identify the selected signing key; selector-only
`X509Data` additionally requires a matching signing-certificate companion.
When generated certificate identity replaces existing `X509Data` assertions,
caller-owned `X509CRL`, extension children, and container attributes remain in
the same source.
Named signing keys
require a matching template `KeyName` even when only one key is supplied. A
named key with no template `KeyName` fails unless `--lax-key-search` explicitly
opts out of lookup. Verification and encryption instead leave a `KeyName`-less
template unconstrained when one explicit key is supplied. Lax signing treats
each comma-separated key and certificate chain as one candidate and continues
past malformed, mismatched, algorithm-incompatible, or policy-rejected
candidates until it finds a usable one; it never weakens the compiled signing
policy. Preserved `KeyValue`, `DEREncodedKeyValue`, and `X509Data` identities
are checked during each attempt rather than only after selecting a key. The CLI
rejects an oversized candidate ring before opening any private-key source, and
every successfully read private-key source and certificate companion is also
charged to one invocation-wide external-material byte budget before decoding.
When signing- or verification-key selection consumes document hints, the CLI recursively materializes
same-document `KeyInfoReference` sources under the operation policy's shared
depth and key-candidate limits. Referenced `KeyName` and public identity sources therefore
participate in the same selection and validation as direct children. Missing,
ambiguous, non-`KeyInfo`, cyclic, over-budget, and external references fail
closed; the CLI never reads external key metadata implicitly.

For signing and verification references, `--url-map:<URL> <FILE>` explicitly
supplies a detached resource. Repeat the option for distinct resolved URIs;
duplicate URLs or missing URL parameters are errors. The map is exact and, by
default, has no filesystem or network fallback.

`--enabled-reference-uris <list>` restricts the `Reference` URI classes, a
comma-separated list of `empty`, `same-doc`, `local`, `remote` and `any`, as
libxmlsec1 reads it, mapped onto the policy's URI classes: `local` admits a
`file:` URI with no authority or the `localhost` one, or one without a scheme,
`remote` any other scheme or a `file:` URI naming another host (RFC 8089), and the
operation refuses a reference outside them; a `--url-map` entry outside them is
not read. Listing `local` (or `any`) also lets the
command read a local `Reference` no `--url-map` names, as libxmlsec1 opens it:
a relative path from the working directory, a `file:` URI by its path, held to
`--uri-read-bytes-limit` and the shared material budget like a mapped file.
Verification reads it only after the signature value verified; no remote URI is
ever fetched.
`--enabled-key-data <list>` restricts verification to the listed `KeyInfo`
sources (`key-name`, `key-value`, `der-encoded-key-value`, `x509`,
`key-info-reference`, `retrieval-method`); a child of another kind is passed
over unread, as libxmlsec1 passes it over, while a key or certificate given on
the command line stays usable. A key type name (`rsa`, `dsa`, `ec`, `dh`)
admits a `KeyValue` child of its type, so `key-value,rsa` reads an
`RSAKeyValue` and passes over an `ECKeyValue`; other key type names are
accepted and enable no source. Mapped file capacity is checked before
allocation against individual and aggregate compiled resource limits, including
transient reallocation if a file grows during reading. Verification also charges
mapped bytes against the budget shared with configured certificate/key material.

Four options set how many elements one operation reads, spelled as in libxmlsec1:
`--max-references <count>` for the `Reference` elements of a signature,
`SignedInfo` and its Manifests together (`sign`, `verify`), and
`--max-transforms`, `--max-key-info-children` and `--max-x509-data-children`
for the children of one `Transforms`, `KeyInfo` and `X509Data` (also `encrypt`
and `decrypt`). Without the option the limits on references, transforms and
`X509Data` children are 10, as in libxmlsec1, and a document with more is
refused. `KeyInfo` children differ: libxmlsec1 counts them only up to the one
that yields the key, while here every child is read before a key is selected, so
without the option the compatibility profile's own limit applies and a document
for many recipients stays readable. `0` lifts a limit only as far as that
profile's, and a larger count is held to it; libxmlsec1's `0` sets no limit.

`--url-map` supplies reference data, not external KeyInfo metadata; verification
permits only same-document RetrievalMethod and KeyInfoReference URIs. Both commands
use the 2012 OPC Relationship Transform normalization contract; package-level
conformance is separate from XMLDSig signature verification. `--relationship-legacy`
selects libxmlsec1's historical Relationship output instead, the form signatures
made by older xmlsec versions digest ([Relationship transforms](relationship-transforms.md)).

For RSA, DSA, P-256, P-384, and P-521 signing, `--pwd` decrypts
password-protected PKCS#8 PEM or DER supplied through the matching private-key
option. The generic `--privkey-pem` option also accepts OpenSSL traditional
encrypted PKCS#1 RSA, DSA, and SEC1 P-256/P-384/P-521 PEM. The container label,
headers, or DER structure select encrypted versus plain decoding first: a
supplied password is ignored for a plain key, while a missing or wrong password
for an encrypted key fails without a plaintext fallback, before output is
committed, and is never included in diagnostics.
`--keys-file FILE` imports a bounded xmlsec `keys.xml` store for sign, verify,
encrypt, and decrypt. Named HMAC/DSA signers, named HMAC/RSA/EC public
verification keys, direct AES content keys, and RSA-OAEP encryption recipients are selected
from the same caller-owned inventory; an imported key never bypasses the
operation policy. XML `RSAKeyValue` entries are public-only and cannot recover
an encrypted recipient key; use `--privkey-pem`, `--privkey-der`, or `--pkcs12`
for RSA decryption. `--pkcs12[:NAME] FILE --pwd PASSWORD` supplies one private
key and its certificate chain for sign or RSA decryption. Bundles with multiple
private keys are rejected rather than selecting an arbitrary bag. Neither
option triggers network lookup or implicit key discovery. See
[Key management](key-management.md) for the byte-oriented library API and trust
model.

Verification accepts `-` as the conventional stdin marker. Verification starts
at the document root and uses the first descendant `Signature` in document order.
For documents with multiple operation subtrees, `--node-id <id>` moves that start
node and verifies its first descendant `Signature`, matching libxmlsec1's
depth-first `xmlSecFindNode` selection; missing and duplicate IDs fail closed.
The standard `ID`, `Id`, and `id` local names are recognized whether
unqualified or namespace-qualified, including `wsu:Id` and `xml:id`. Signing
applies the same start-node contract and mutates only the
selected template's digest, signature, and optional key-info placeholders.
Custom ID declarations match libxmlsec1's two request-local forms:
`--add-id-attr NAME` registers an attribute local name on every element, while
`--id-attr[:ATTR] [NAMESPACE-URI:]ELEMENT` (default `ATTR` is `id`) limits the
registration to one element local name. Without `NAMESPACE-URI:`, that local
name matches elements in any namespace, as in libxmlsec1; with the component
present, it matches that exact namespace (`:ELEMENT` means no namespace).
Registrations affect both
`--node-id` selection and same-document reference resolution; duplicate ID
values remain ambiguous and fail closed.
XPath and XPath Filter 2.0 signing and verification use libxmlsec1's legacy
`here()` binding at this CLI compatibility boundary, so CLI-produced signatures
round-trip with the donor. The Rust library API retains the XMLDSig specification
binding by default and requires an explicit opt-in for legacy documents.
Repeatable named raw public-key and explicit-certificate options form a key set.
Direct `KeyName` entries in the selected signature are ordered alternative
lookup sources. Each name that matches must identify exactly one supplied key;
duplicate matches for that name fail as ambiguous, unmatched names are skipped,
and strict lookup fails if none of the names select a key. Distinct matching
names are searched in document order.
`--lax-key-search` is the explicit opt-out. A signature without `KeyName` does
not request a different identity, so its sole explicit key remains usable even
when that key has a registry name. For a repeated explicit key set, lax lookup
ignores `KeyName` identity and selects the first compatible option in command-line
order, matching libxmlsec1's key-type search rather than treating ambiguity as a
strict lookup failure. Both strict and lax searches parse the document, process
References, and canonicalize `SignedInfo` once; only the final signature
primitive is retried across candidates.

`--output` follows the upstream filename-template contract. The first
`{inputfile}` token is replaced with the input file's basename after removing
its final extension, for example `--output 'signed-{inputfile}.xml'` with
`templates/order.tmpl` writes `signed-order.xml`.

Encrypt and decrypt binary data with a direct AES key:

```sh
xmlsec1 encrypt --aes-key:content content.key \
  --binary-data plaintext.bin --output encrypted.xml encrypted-data.tmpl
xmlsec1 decrypt --aes-key:content content.key \
  --output plaintext.bin encrypted.xml
```

Files passed through `--aes-key` (`--aeskey` is an alias) use libxmlsec1's
binary-key contract: their
bytes are consumed verbatim rather than guessed to be Base64 text. Reads are
bounded to the largest supported AES key before allocation. `decrypt`
accepts both standalone `EncryptedData` and encrypted elements embedded in a
larger XML document; `--node-id` selects an ID-bearing operation start node and
then operates on the first `EncryptedData` descendant in document order, matching
the donor command's selection behavior.
`encrypt --xml-data DATA` fills the first `EncryptedData` of the template and
encrypts a node of `DATA`: the element named by `--node-id` (resolved in `DATA`,
not in the template), else the first element in document order matching
`--node-name [<namespace-uri>:]<name>` (split at the last colon; without a
namespace URI only un-namespaced elements match), or the document element without
either. An `Element` template replaces that element with the filled
`EncryptedData`; a `Content` template replaces only its children. The result is
the updated `DATA` document, so decryption restores it, and it must satisfy the
same XML input limits (size, depth, nodes, namespaces) that decryption applies.
Only the `EncryptedData` moves into `DATA`, so a template whose `EncryptedData`
refers by `#id` or `#xpointer(...)` to nodes outside itself is rejected rather
than producing output with a dangling reference. The references checked are the
ones decryption resolves (`CipherReference`, `RetrievalMethod`,
`KeyInfoReference`, `DataReference`, `KeyReference`), in the result, so an ID that
`DATA` also uses is rejected as ambiguous; `URI` attributes of application
metadata are preserved without a check. A template without a default namespace keeps none when its
new parent declares one (`xmlns=""` is added unless the template already has it).
`--session-key aes-128|aes-192|aes-256` names the content key that the
template's `EncryptedKey` recipients transport. It must match the template's AES
`EncryptionMethod`; the key is always freshly generated, with or without the option.
Encryption preserves the template's `Id`, `Type`, `MimeType`, existing `KeyInfo`
metadata, `EncryptionProperties`, and RSA-OAEP parameters. It may populate an
empty `KeyInfo` placeholder with generated key or recipient metadata while
replacing the cryptographic `CipherValue` payloads.
The selected `EncryptedData` and every existing template `EncryptedKey` must
contain exactly one direct `CipherData` with one direct `CipherValue`. Each
`EncryptedKey` must also contain exactly one direct `EncryptionMethod`;
optional `DigestMethod`, `MGF`, and `OAEPparams` children must each occur at
most once. Ambiguous or incomplete recipient metadata is rejected before key
wrapping. The content `EncryptionMethod` is validated under the same structural
contract before encryption: optional `KeySize` is singular, positive, and must
match the fixed AES algorithm URI, while OAEP-only children are rejected.
When nested recipient `KeyInfo` already carries `RSAKeyValue`, an X.509
certificate, or `DEREncodedKeyValue`, that cryptographic identity must match
the selected RSA wrapping key. Unmatchable or contradictory metadata is
rejected before encryption rather than being preserved beside ciphertext for
a different recipient. Selector-only `X509Data` (`X509SubjectName`,
`X509IssuerSerial`, `X509SKI`, or `X509Digest`) is matched against certificates
supplied through `--pubkey-cert-pem` or `--pubkey-cert-der`; a bare public key
cannot satisfy certificate identity metadata. `KeyName` remains a lookup hint
and empty `X509Data` remains a non-binding placeholder.
All nested recipient `KeyInfo` elements share the operation's embedded-key,
X.509 binary-data, and XML Base parsing allowances; each recipient does not
receive a fresh default limit. Candidate limits are checked before decoding.
For `--xml-data`, a missing template `Type` is materialized as XML Element
metadata so a later embedded-document decrypt can perform XML replacement. As
in libxmlsec1, the input is parsed as an XML document: Element encryption
serializes its document element, while Content encryption serializes only that
element's children and materializes inherited namespace bindings on those
children. Text children retain their XML lexical representation, including
entity references and CDATA sections, so text cannot become markup. XML
declarations and document-boundary nodes are not encrypted as replacement
plaintext. The source document and resulting plaintext are checked against
their respective compiled resource ceilings.
Repeatable AES or RSA key options form a key set. A direct content-key `KeyName`
must select exactly one AES key, while a recipient `KeyName` inside
each `EncryptedKey` must select exactly one RSA wrapping key. Multi-recipient
templates build one wrapped content key per recipient, preserving each
recipient's OAEP parameters and document order; every recipient must resolve
without missing or duplicate key matches. Under lax lookup, compatible wrapping
keys are consumed in command-line order rather than reused for every recipient.
Compatibility includes any preserved `RSAKeyValue`, X.509, or
`DEREncodedKeyValue` identity, so lax lookup skips an earlier syntactically
valid key when it contradicts the recipient metadata.
Named and unnamed recipient slots remain distinct identities. An unnamed template
does not constrain the sole explicit key; missing and duplicate matches fail
unless `--lax-key-search` is supplied.
An empty template `KeyInfo` is populated with generated direct-key identity or
recipient metadata, so strict decryption retains the selected key name.
RSA private-key decryption accepts the upstream
`key.pem,certificate.pem,...` option syntax, consumes the first component as
the decryption key, and validates every certificate companion before decrypting.
The first companion certificate must contain the private key's public key;
remaining companions must be structurally valid certificates. Lax lookup skips
an invalid compound candidate as a unit rather than retaining its private key.
All asymmetric key and certificate files are read through one absolute
process-safety ceiling before format decoding. Certificate companions are
charged by source bytes before decoded DER is retained, so PEM padding and
repeated paths cannot bypass the aggregate external-resource budget.
Verification also deduplicates
repeated certificates within each lookup or trust role, validates every
explicit trust input even when a raw public key is selected, and charges every
read certificate source to the compiled aggregate external-resource budget
before retained DER is deduplicated.
Repeatable named private keys form one resolver: each nested `EncryptedKey` is
matched to its own key, and duplicate keys for the same recipient fail as
ambiguous instead of preventing distinct recipients from sharing an invocation.
Without `--lax-key-search`, each of several keys is read when decryption tries a
recipient that asks for it, so the key of a recipient that is never tried is
neither checked nor charged. With it, and for a single unnamed key, every key is
read, checked and charged before decryption starts.
Strict verification treats every selected public-key option as explicit
configuration and fails on any load, certificate-resolution, or key-policy
error. Only `--lax-key-search` may skip an unusable verification candidate.
Named AES and RSA decryption keys obey the selected `EncryptedData` or nested
`EncryptedKey` name unless lax lookup is requested. Selecting a standalone
`EncryptedData` by its own `Id` still returns opaque decrypted bytes rather than
routing them through XML document replacement. `--binary-data` requires a
standalone `EncryptedData` template and rejects templates explicitly typed as
XML `Element` or `Content`; embedded templates require `--xml-data` so every
successful encryption has a reciprocal document-replacement decryption path.
Supplying `--binary-data` and `--xml-data` together is rejected before either
payload is read; encryption requires exactly one payload mode.
Lax AES-GCM lookup retries a bounded key set inside one authenticated
decryption operation and releases each rejected plaintext before trying the
next key. Standalone decryption stops at the first authenticated plaintext;
document replacement stops at the first plaintext that also satisfies the XML
replacement contract. AES-CBC provides no key authentication, so decryption
requires metadata to select exactly one distinct key identity and rejects
unordered distinct candidates rather than treating valid padding as proof of
the correct key. Repeated copies of identical key bytes remain one identity,
while every source lookup or unwrap still consumes the operation work budget.
The CLI rejects signing, explicit verification, AES encryption/decryption, and
RSA encryption/decryption key rings above their compiled candidate ceilings
before opening any candidate file. Oversized lax searches therefore cannot turn
post-load cryptographic or certificate-path bounds into unbounded filesystem and
key-decoding work.
A direct `--aes-key` cannot satisfy an `EncryptedKey` recipient embedded in the
template, so that inconsistent combination is rejected rather than preserving
a stale wrapped key.

For HMAC templates, both `sign` and `verify` accept `--hmac-key[:name] path` and
read the file as raw secret bytes; certificate companions are not applicable.
The compatibility CLI accepts the legacy 40-bit minimum used by the donor
suite, while library callers retain the typed policy default of 128 bits.
Named HMAC and asymmetric options participate in the same `KeyName` selection
and candidate-budget rules. The compatibility boundary likewise admits legacy
DSA 1024/160 keys for DSA-SHA1; the core signing and verification policies keep
their 2048-bit default unless callers explicitly choose otherwise.

Generate an AES key store using the upstream command shape:

```sh
xmlsec1 keys --gen-key:content aes-256 keys.xml
```

The key name is optional. `--gen-key aes-128` writes an unnamed key without a
`KeyName` element, while `--gen-key:content aes-128` writes the supplied name.

## Compatibility boundary

The command and status surface is available now, while individual key formats,
algorithms, selectors, and policy controls remain capability-limited. Current
private-key loading accepts plain and password-encrypted PKCS#8 RSA, DSA, P-256,
P-384, and P-521 in PEM or DER. The generic PEM option additionally accepts
plain or OpenSSL traditional encrypted PKCS#1 RSA, traditional DSA, and SEC1
P-256/P-384/P-521 keys. The generic DER option accepts their plain containers.
`--privkey-p8-pem` and `--privkey-p8-der` are accepted as upstream PKCS#8
aliases. The template signature method selects the key family before decoding,
while ECDSA keys select their curve from PKCS#8 or SEC1 parameters. Explicit
PKCS#8 options reject traditional containers rather than silently broadening
their documented format contract.
Modern signing uses the same template-selected key loading and `CryptoProvider`
path: Ed25519, Ed25519ctx, Ed25519ph, Ed448, and Ed448ph accept PKCS#8 keys;
ECDSA and reference digests support SHA-3. Authenticated signature contexts are
forwarded unchanged during candidate-key verification. ML-DSA and SHA-2 SLH-DSA
methods require the `experimental-pq` build feature; capability queries do not
advertise them in builds without that feature. These experimental XML methods
are not standardized algorithm URIs; see [XMLDSig details](xmldsig.md).
The compatibility executable explicitly permits compiled PQ XML methods for both signing
and verification; core library defaults still require an explicit algorithm allowlist.
ML-KEM-512/768/1024 also require `experimental-pq`. In such builds,
`list-key-data` and `check-key-data` expose the `ml-kem` key data only when the
selected crypto engine supports KEM; as in upstream libxmlsec1, the ML-KEM
`EncryptedKey` is ordinary `enc-key` data, not a separate handler.
For a template with an ML-KEM `EncryptedKey`, `sign` and `encrypt` take the recipient
`--pubkey-pem`/`--pubkey-der`; `verify` and `decrypt` take the recipient
`--privkey-pem`/`--privkey-der` or `--pkcs8-pem`/`--pkcs8-der`, with `--pwd`
for protected PKCS#8. For `sign` and `encrypt`, `--keys-file` can select a named
public ML-KEM key encoded as `dsig11:DEREncodedKeyValue` (Base64 DER SPKI,
XMLDSig 1.1 §4.5.9 and RFC 9935 §4). This is an extension beyond the donor's
ML-KEM XML key-store support, not a new key encoding. Private recipient keys
use PKCS#8 (RFC 9935 §6); `--keys-file` cannot supply them for `verify` or
`decrypt`, and the diagnostic names the command and the applicable PKCS#8 options.
Missing recipient inputs are reported directly rather than as KeyName ambiguity.
Certificate public-key options and `--pkcs12` are not supported by these CLI KEM
selectors; diagnostics name the option and command before reading key files.
Mixing ordinary signing keys with a KEM template is rejected,
and recipient-only options without a mechanism report which option is
inapplicable. KEM/HMAC verification validates message integrity but cannot
establish sender identity; as libxmlsec1 does, the compatibility CLI takes the
recipient key for the trusted key through
`KemSignatureTrust::AcceptRecipientKey`, so it needs no `--insecure`. These are
experimental libxmlsec1 bindings, not standardized W3C algorithms.
The compatibility CLI explicitly enables direct KEM-to-CBC through
`KemContentAuthentication::ExternalAuthenticated`; unlike the Rust API's safe
default, it preserves the donor's CBC behavior. The CLI does not verify an
external authenticator. Authenticate the complete input before `decrypt` and
bind external integrity protection of `encrypt` output to its encryption key
(XMLEnc 1.1 §6.1.1), or use GCM. A successful CBC-padding check
does not confirm an ML-KEM ciphertext or identify its sender.
KEM recipient selection in `sign`, `verify`, and `decrypt` follows the core's resolved source graph,
including same-document `KeyInfoReference` and caller-declared `--id-attr`
registrations. Named private options in `verify` retain `KeyName` selection;
`--lax-key-search` is the explicit opt-out from name matching.
An explicitly pinned ordinary HMAC key still ignores unused `KeyInfo` hints;
it does not bypass a direct or same-document referenced encapsulation mechanism.
Private ML-KEM inventory entries require exactly decryption usage, not verification,
encryption, signing, or mixed usages.
Public verification accepts SubjectPublicKeyInfo,
PKCS#1 RSA public keys, and X.509 certificates. Encryption accepts RSA public
keys or RSA X.509 recipient certificates in PEM or DER. Explicit verification
certificate options pin verification to that certificate's public key instead
of permitting an embedded `KeyInfo` to select another identity. Certificates
discovered from document-controlled `X509Data` require a path through any
`--untrusted-*` intermediates to a caller-supplied `--trusted-pem` or
`--trusted-der` anchor. They are accepted without an anchor only when
`--insecure` explicitly disables trust validation. An explicit certificate
remains a caller-pinned identity; when separate anchors are supplied, it must
also build a valid path to one of them. `--verify-crls` applies to that validated
path and does not turn a pinned certificate without anchors into a chain-based
trust source. Direct XMLEnc keys accept
AES-128/256; RSA-OAEP supports both the XMLEnc 1.0 `rsa-oaep-mgf1p` and XMLEnc
1.1 parameter contracts. PKCS#12, platform crypto stores, external DTDs,
implicit network access, and unsupported CLI policy knobs fail rather than
weakening policy or falling back.

The compatibility CLI accepts `--X509-skip-strict-checks` at the explicit donor
boundary. In libxmlsec1 the OpenSSL backend selected by the compatibility
target does not consume this flag; only GnuTLS/NSS adapters apply
backend-specific relaxations. RustCrypto has no corresponding security-level
switch and already verifies every certificate signature algorithm implemented
by the provider, so the flag deliberately does not weaken path validation.

Filesystem arguments remain native `OsString` values, so Unix paths are not
required to be UTF-8. Values immediately following valued options are consumed
verbatim, including names beginning with `-`, matching the upstream parser.

The integration suite invokes a minimal checked-in snapshot of the newest libxmlsec1
release's `testDSig.sh`, `testEnc.sh`, and `testKeys.sh` files without modification or a
Python translation layer. Covered runner cases include signature failure
classification, an AES-GCM decrypt/encrypt/decrypt cycle, and AES key-store
generation. `cargo run -p xml-sec-tools -- donor-fixtures --cli` refreshes only those
scripts and selected vectors from the committed state of a libxmlsec1 checkout
(`donors/xmlsec/tests`, or the tests directory `XMLSEC_DONOR_ROOT` names) and
prints the upstream commit it copied; no commit is stored. The snapshot follows
the newest release, as the CLI does: CI compares it with that release, so a new
one is taken in with a regenerated, reviewed snapshot. The native CLI package tests require
no network checkout or system `xmlsec1`; separate workspace interoperability
tests build the C implementation (its newest release in the required jobs) as
an external oracle. The generated
[compatibility ledger](compatibility-ledger.md)
records implemented commands and options separately from planned surface.
