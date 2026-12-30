# Migrating From libxmlsec1

The comparison baseline is upstream libxmlsec1: its newest release (1.3.14),
and master (1.4.0), whose behavior the library follows where the two differ.
Consult the generated
[declaration and behavior ledgers](compatibility-ledger.md) for exact outcomes
and for each difference between the builds.

The library offers the generic public C API of both, except the functions that
read or write a file, load external entities or take a libxml2 parser context:
`xmlSecParseFile`,
`xmlSecParsePrepareCtxt`, `xmlSecSetExternalEntityLoader`,
`xmlSecBufferReadFile`, `xmlSecKeyReadBinaryFile`, `xmlSecSimpleKeysStoreLoad`,
`xmlSecSimpleKeysStoreLoad_ex` and `xmlSecSimpleKeysStoreSave`. A program that
calls one of them does not compile, and has to be changed: it reads the bytes
itself and passes them to the memory functions, and adopts the keys of a store
one by one. The ledger classifies these functions as
[`not-offered-c-surface`](compatibility-ledger.md#not-offered-c-surface). The
GOST klass getters are declared and return null.

Apart from these, a program written for 1.3 keeps reading and setting the
fields of the contexts, keys and stores, and keeps the names 1.4 removed; a
program written for 1.4 uses the getters, setters and lookup functions 1.4
introduced. Both work on the same objects. The private
headers of 1.4 (`xmlsec/private/*.h`) are not shipped: a program that defines
`XMLSEC_ALLOW_PRIVATE_HEADERS` to reach a structure drops those includes, since
the public headers declare it. The values of `xmlSecAllocMode` are the ones of
1.3, with `xmlSecAllocModeInvalid` as -1, so a program compiled with the
headers of upstream 1.4 must be recompiled with these.

Native Rust, the process CLI, C source compatibility, libxml2 DOM compatibility
and binary ABI are independent tiers. The `xml-sec-xmlsec1` library implements
part of libxmlsec1's generic C headers over the core, but claims no C tier yet:
the ledger counts what it declares, and an unmodified C binary cannot load it
in place of libxmlsec1: it installs as `libxmlsec1-rs`, next to upstream, not
under its SONAME ([installing the C libraries](packaging.md)). No backend-specific header
(OpenSSL, NSS, GnuTLS, GCrypt, CNG, CryptoAPI) is provided and none is planned:
those headers hand out the backend's own objects, and the library consumes no
C library. C code reaches the same algorithms and key loading through the
generic `xmlSecCrypto*`, `xmlSecCryptoApp*` and klass identity entry points.

On Windows the library is libxmlsec1's default `UNICODE` build:
`xmlSecWin32ConvertTstrToUtf8` and `xmlSecWin32ConvertUtf8ToTstr` take and
return UTF-16 strings, and the headers declare them as `LPCWSTR` and `LPWSTR`
rather than `LPCTSTR` and `LPTSTR`, so a program built without `UNICODE` passes
wide strings to them or fails to compile, instead of handing narrow ones to a
UTF-16 reader.

The XSLT transform (`xmlSecTransformXsltId`) runs the core's XSLT 1.0 engine.
libxslt's security preferences are our own functions shaped like libxslt's
(`xs_xslt.h`, linking no libxslt): rename `xsltNewSecurityPrefs`,
`xsltSetSecurityPrefs`, `xsltSecurityAllow`, `xsltSecurityForbid`,
`xsltSetDefaultSecurityPrefs` and `xsltFreeSecurityPrefs` to
`xsNewSecurityPrefs` and so on, keep the `xsltSecurityPrefsPtr` type and
`XSLT_SECPREF_*` names, and leave out `xsltCleanupGlobals`, which has nothing
to clean. While the library is initialized its own block, forbidding every
option, is the default, as with libxmlsec1 master.

`xmlSecTransformXsltSetDefaultSecurityPrefs` takes the read checks as set
(forbid, allow, or a check function of the program). A stylesheet then reads
`xsl:import`, `xsl:include` and `document()` resources when the check allows
them, decided in libxslt's order. A URL without `://` meets the
`XSLT_SECPREF_READ_FILE` check with the URL itself as its path, whatever comes
before a `:` (so `urn:doc` is a file read). A URL with `://` is parsed as a URI
reference: a scheme other than `file` meets `XSLT_SECPREF_READ_NETWORK`, no
scheme or `file` the `XSLT_SECPREF_READ_FILE` check with its unescaped path,
and a URL that is no URI reference is refused. A check function receives a
NULL transformation context for every read, where libxslt passes the running
transformation's for a `document()` read: a check that allows runtime reads by
testing its context refuses them here. Only a check's `0` refuses: any other
value allows the read, as in libxslt, so a check that fails on the NULL
context and returns `-1` lets the read through, and one that must refuse on an
error returns `0`. One departure: libxmlsec1 leaves the read to libxslt, which loads
through libxml2's input callbacks and the file system, while this library
reads the bytes added to the operation's context (`xsDSigCtxAddResource`,
`xsEncCtxAddResource`) and then the callbacks registered with
`xmlSecIORegisterCallbacks`, never the file system. A program that served
these resources through `xmlRegisterInputCallbacks` registers the same
functions with `xmlSecIORegisterCallbacks`. The reads count against the
operation's external-resource limits. The library writes no file, URL or
directory for a stylesheet, so a write check other than forbid is reported as
not offered.

The library runs every operation under its libxmlsec1-compatible policy. A C
deployment narrows it with `xsPolicyRestrict` (`xmlsec/xs_policy.h`), passing
the bytes of an [`xml-sec-config` document](policy-configuration.md) and the
name of a profile whose inheritance root is `base = "XmlSecCompatible"`: every
operation's policy is replaced at once, only ever narrowed, and the enabled
transforms and key data of a context narrow further on top.

The count limits of a context (`maxReferences`, `maxTransforms`,
`maxKeyInfoChildren`, `maxX509DataChildren`) start at 10, as in libxmlsec1
1.3.14, and only narrow that policy: a larger value or `0` lifts the context's
own limit, never the policy's. A signature with more than 10 references needs
`maxReferences` raised before it is signed or verified, as with 1.3.14;
earlier libxmlsec1 releases have none of these limits.

The EdDSA, ML-DSA and SLH-DSA klasses (`xmlSecKeyDataEdDSAId`,
`xmlSecTransformEdDSAEd25519Id`, `xmlSecTransformMLDSA44Id`,
`xmlSecTransformSLHDSA_SHA2_128f_Id` and the rest of their families) take
master's names and URIs. Their keys load from PEM, DER, PKCS#8, PKCS#12 and
certificates; a key's size is its public key in bits, as OpenSSL reports it.
The library policy admits the ML-DSA and SLH-DSA methods from the
`XmlSecCompatible` profile, which verifies them as libxmlsec1 does when built
with them; the other profiles admit them only through an explicit allowlist. A method reads its `SignatureContext` from
`SignatureMethod` only, as the core and libxmlsec1 master do: pure Ed448 reads
one too (libxmlsec1 does not), a context on a method that takes none or a
second context fails the read rather than being ignored, and `eddsa-ed25519ctx`
without a nonempty context fails it as well.

Beside the input callbacks, a C caller may fetch external resources itself
(`xmlsec/xs_resources.h`): `xsDSigCtxListResources` lists the external
References signing a template reads, `xsEncCtxListResources` the
`CipherReference` of an `EncryptedData` and, when the context has no key, those
of the `EncryptedKey`s its `KeyInfo` context reads, each with its element, the
URI as written and the key to add its bytes under; a listing reads the
transforms as the operation does, registered klasses included.
`xsDSigCtxAddResource` and `xsEncCtxAddResource` keep those bytes on the
context, read instead of the callbacks, in the `KeyInfo` work as well (by
verification only after the signature value verified). A
verification needs nothing from outside before that: the context reads
`KeyInfo` under the library policy's same-document key retrieval.

## Choose A Migration Boundary

| Existing integration | Current migration |
| --- | --- |
| XMLDSig/XMLEnc documents and templates | Exercise the original bytes through the Rust API and reciprocal corpus/oracle tests |
| A subprocess using `xmlsec1` | Build the separate `xml-sec-cli` package and test the same argv, exit result and output bytes |
| New or ported Rust application | Compile typed policy and use `XmlSecurity` with explicit provider, keys and expected targets |
| C calls such as `xmlSecDSigCtxVerify` | Requires an application port; source/ABI compatibility is not delivered |
| Documents held as an `xmlDocPtr` | Port the tree calls to the tree functions of `xml-sec-libxml2` (`xmlFoo` becomes `xsFoo`, node fields are read through accessors) and use the [C API](c-api.md#tree-documents) on a tree document, which signs, verifies, encrypts and decrypts the tree in place; no libxml2 is involved |
| Backend-specific key pointers | No pointer/layout equivalence; use provider-neutral Rust handles or retain the existing integration |
| Custom transform klasses registered with `xmlSecTransformIdsRegister` | Run inside `xmlSecDSigCtxSign`, `xmlSecDSigCtxVerify` and `xmlSecEncCtxDecrypt` as steps of the core's chain, admitted by the operation's policy and charged to its budgets; each klass runs once, on the object its reference context read as the pre-execute callbacks left it, and a klass that takes or gives node sets, one taking octets and giving a node set included, runs when verifying and decrypting but not while signing. In Rust, an operation context takes the same through `caller_transforms` (`xmldsig::caller`), where a node-set step also runs while signing a tree-backed document and is refused on a parsed one, also for an empty set; a node set a step gives lands on the caller's tree the chain started on, also after a step that gave octets |

The [CLI guide](cli.md) owns complete option, output and exit semantics. Use a
distinct executable path during qualification, not a system-wide replacement.
Do not overwrite an existing installation merely because the command name matches.

## Translate Intent, Not Context Layout

| libxmlsec1 concept | Rust boundary |
| --- | --- |
| Crypto initialization/selection | Explicit `CryptoProvider`; no process-global provider registry or fallback |
| DSig/Enc context flags | Typed compiled operation policy, separate from request data |
| Trusted keys and key manager | Caller-owned `KeyInventory`, usage constraints and explicit trusted-key/path validation |
| `KeyInfo` lookup | Untrusted candidate discovery; not a trust-anchor grant |
| Registered ID attributes / start node | Explicit `IdAttributeRegistration`, retained identities and request target selection |
| URI callbacks | Caller-provided resource maps/resolvers within compiled URI and work limits; the operation lists what it needs (`key_resources`, `needed_resources`) |
| Signature status | Typed processing result plus authenticated expected-target evidence |
| In-place DOM changes | `XmlDocument` generation-aware sign/encrypt/decrypt commit; in a C program, edits of a tree document through the tree functions of `xml-sec-libxml2` |
| Debug/global error queue | Typed errors; no shared OpenSSL error queue or credential-bearing token diagnostics |

Use the [executable examples](examples.md). The sign/verify pair executes a
real RSA-SHA256 template with an explicit public key and expected Invoice ID.
The policy-bound round-trip also demonstrates why an unsigned sibling must not
be accepted even when every cryptographic signature is valid.

## Preserve Security Differences

- Library defaults are restrictive. The compatibility CLI explicitly admits
  some legacy donor algorithms, key sizes and semantics that the Rust API denies.
  Do not copy CLI permissions into a production library profile indiscriminately.
- `XmlSecCompatible` preserves specific documented reading semantics; it does
  not mean every native backend, option, callback or struct is supported.
- Verification checks the `SignatureValue` before it reads anything a Reference
  names, and then gives every Reference its own result. libxmlsec1 digests the
  References first and stops at the first mismatch, so its input callbacks also
  run for a forged signature and may not run for every file of a changed one.
- libxmlsec1 hands its input callbacks the `URI` attribute as written; this
  library resolves it against the inherited `xml:base` first (XML Base,
  RFC 3986 section 5). Neither decodes percent escapes: the
  callback, or the caller that adds the bytes, does so once when it turns the
  URI into a file name. A relative name such as `contract.pdf` is a local file
  to this library and libxmlsec1 1.3.14, and a remote one to earlier releases,
  so a caller that enables `xmlSecTransformUriTypeLocal` alone refuses it there.
- The OPC Relationship transform reads the inclusive C14N of the node set it
  is given (XMLDSig 1.1 section 4.4.3.2). libxmlsec1 serializes the whole
  document instead, so it refuses any node set it cannot see covers the
  document, including a set listing the document node itself; this library
  processes such a set, and a subset, as the octets they stand for. The
  historical output that `XMLSEC_DSIG_FLAGS_RELATIONSHIP_LEGACY`,
  `XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY` and `--relationship-legacy`
  select serializes the whole document here too, and takes only the whole
  document, as libxmlsec1 1.3.14 does. libxmlsec1 master removed that output
  and its flags; this library keeps both.
- A transform chain with the OPC Relationship transform must canonicalize its
  output next with inclusive C14N 1.0 (ISO/IEC 29500-2 sections 13.2.4.24 and
  13.2.4.4), in the C library as in a chain read from XML. libxmlsec1 accepts
  any transform or none after it and passes its output on; this library
  refuses such a chain, the historical output included.
- The enveloped-signature transform has no separate refusal for a `Transform`
  node without a document. libxmlsec1 master added one because a detached
  libxml2 subtree has a null document, which would match any other null
  document. Here every node belongs to a document, an unlinked one included,
  and the handle of a freed node is refused, so the case cannot arise. Input
  from another document is refused in both.
- The key-data and transform registries follow libxmlsec1 master. A program
  written for 1.3 meets these differences: registering a second klass under a
  name, algorithm identifier or element already taken fails; the list of klasses
  a context enables selects among the registered ones, so a klass is registered
  before it is put there; a klass registered with
  `xmlSecKeyDataIdsRegisterDisabled` or `xmlSecTransformIdsRegisterDisabled`
  works only in a context that enables it; and a `RetrievalMethod` whose `Type`
  names no enabled klass is refused, whatever the flags. A program that calls
  `xmlSecInit` has both registries filled. The debug dumps keep the release's
  text for an empty list, `all`.
- As in libxmlsec1 master, the crypto library registers these transforms
  disabled: `camellia128-cbc`, `camellia192-cbc`, `camellia256-cbc`,
  `chacha20`, `dsa-sha1`, `dsa-sha256`, `ecdsa-ripemd160`, `ecdsa-sha1`,
  `ecdsa-sha224`, `ecdsa-sha3-224`, `hmac-md5`, `hmac-ripemd160`, `hmac-sha1`,
  `hmac-sha224`, `kw-tripledes`, `md5`, `ripemd160`, `rsa-1_5`, `rsa-md5`,
  `rsa-pss-sha1`, `rsa-pss-sha224`, `rsa-pss-sha3-224`, `rsa-ripemd160`,
  `rsa-sha1`, `rsa-sha224`, `sha1`, `sha224`, `sha3-224`, `tripledes-cbc`,
  `x25519` and `x448`. Reading a document that uses one fails with
  `XMLSEC_ERRORS_R_TRANSFORM_DISABLED`, where 1.3.14 processes it. RSA-OAEP
  uses its digest and its mask generation digest too: both are SHA-1 when the
  document names none, so such a document needs `sha1` enabled. A key
  derivation, in a `DerivedKey` or an `AgreementMethod`, uses the digest of
  its ConcatKDF or the HMAC of its PBKDF2 or HKDF the same way. A program
  that needs one enables it for the whole process, with
  `xmlSecTransformIdsRegister` after `xmlSecCryptoInit`, or for one context,
  with a function such as `xmlSecDSigCtxEnableSignatureTransform`. The list of
  a context replaces the enabled ones of the process, so it names every
  transform the document uses, canonicalization included. Enabling a klass
  admits nothing the operation's policy refuses.
- A same-document `URI` written as a bare name (`#id`) needs no enabled
  XPointer transform; one written as `#xpointer(...)` or `#xmlns(...)` does,
  except `#xpointer(/)`: it selects the whole document without a transform, so
  a context that leaves XPointer out still accepts it, as in libxmlsec1.
- A signature is made and checked by the Rust core, not by running the
  transform contexts of the C library. After `xmlSecDSigCtxSign` or
  `xmlSecDSigCtxVerify`, the `transformCtx` of the signature context and of its
  references lists the transforms as they were read and stays in
  `xmlSecTransformStatusNone`. libxmlsec1 leaves it finished, with the Base64
  and buffer transforms it appended. The debug dumps show the difference; read
  the outcome from the `status` of the signature and reference contexts.
- The C library writes an RSA key's `PrivateExponent` and a DSA key's `X` under
  a private-key request and reads them back only in a `KeyInfo` outside any
  operation (a context whose `operation` is `xmlSecTransformOperationNone`), as
  a key file is written and read. libxmlsec1 reads them in every `KeyInfo`, so a
  document under verification or decryption could hand it a private key; here
  such a `KeyValue` is refused. libxmlsec1 also writes them into the `KeyInfo`
  of a signature or encryption whose write context asks for a private key; here
  that `KeyInfo` gets the public components only.
- An `EncryptedKey` that carries its ciphertext is decrypted whatever operation
  its key serves, in a `KeyInfo` and through `xmlSecEncCtxEncryptedKeyXmlRead`.
  libxmlsec1 encrypts the ciphertext text again for a key that signs or
  encrypts, and takes the result as that key.
- `xmlSecEncCtxEncryptedKeyXmlRead` takes its operation from the `operation`
  field of the `KeyInfo` context, as libxmlsec1 master does, and fails when it
  is `xmlSecTransformOperationNone`. A program that calls it directly sets the
  operation the key serves there (`xmlSecTransformOperationDecrypt` to decrypt
  data with it); the operation of the encryption context has no effect. An
  encryption context that already read a key is reset with `xmlSecEncCtxReset`
  before it reads the next one.
- Certificate discovery and X.509 signature verification are not application
  trust. Keep anchors, purpose, time, revocation and selected-key provenance explicit.
- A complete CRL with a `removeFromCRL` entry is rejected: RFC 5280 section
  5.3.1 admits that reason in delta CRLs only. libxmlsec1 master reads such an
  entry as a certificate that is not revoked. An entry with a
  `certificateIssuer` extension is rejected unless the extension is critical and
  the CRL is indirect (RFC 5280 section 5.3.3); master compares its names in any
  CRL.
- A CRL signed by another certificate of the issuer, as after a CA key
  rollover, is applied like in libxmlsec1 master. That certificate may chain to
  any trusted certificate under the libxmlsec1-compatible profiles; the others
  require the trust anchor of the signer's own path (RFC 5280 section
  6.3.3 (f)). Under every profile it must not be revoked by a supplied CRL
  itself (section 6.1.3 (a)(3)), which master does not check. A CRL that no
  supplied certificate signed is passed over; master fails when such a CRL comes
  from `KeyInfo`.
- `xmlSecCheckVersion` and the ABI compatible mode of `xmlSecCheckVersionExt`
  accept a caller built against the same major and minor version and an equal or
  lower subminor, as libxmlsec1 master does; 1.3.14 accepts only the same
  version. They compare version numbers, not struct layouts.
- SAML audience/recipient/replay and SOAP/XAdES application semantics remain
  caller responsibilities. The optional XAdES adapter currently delivers B-B,
  not complete timestamp or long-term validation levels.
- Optional provider names do not attest approved-service status. Protected key
  containers may still be decoded by RustCrypto before native import.
- XMLDSig verification builds without `std`, but signing, XMLEnc and native
  providers still require it. Without `std` there is no clock: supply the
  verification time for X.509 path validation explicitly.

## Qualification Checklist

Pin the source/release, feature set, provider and deployment target. Replay
representative templates, detached bytes, namespaces, multiple signatures,
IDs, malformed data, wrong keys and tampered ciphertext. Compare actual payloads
and failure classes, not just exit zero. Query `list-*`/`check-*` for the selected
engine, then verify operation policy separately. For the library, check
`accepted(document)` against the expected identity and generation.

Classify every unsupported case in the existing ledger rather than counting it
as a passing interoperability vector. Run `cargo run -p xml-sec-tools -- check-features PROFILE`
and the applicable oracle/provider suites. Use [benchmark artifacts](benchmarks.md)
for performance claims; native results do not prove C bridge performance.

## Pre-1.0 Rust Changes

The unreleased facade after 0.2.0 binds one compiled policy/provider. Its request
handles cannot replace either. `XmlSecError` is a non-exhaustive typed sum of
original causes instead of the former string-only variants; match typed variants
with a wildcard for future additions, never parse diagnostics. Low-level modules
remain available but must receive the same effective policy when used directly.
`CryptoProvider::begin_digest` supplies streaming digest state; custom providers
implement it rather than an independent one-shot hash path. Pin the matching
source revision until the release containing these changes is published.

The 0.2.0 umbrella declared string-only `XmlParse`, `Canonicalization`,
`SignatureInvalid`, `UnsupportedAlgorithm`, `Certificate`, `Crypto` and `Key`
variants. They were not the low-level operation error contract. Do not perform
a mechanical string-variant rename: retained parsing now reports `Document`,
canonicalization reports typed `Canonicalization`, operation failures preserve
their `Verification`, `Signing` or `Encryption` cause, and inventory errors use
`KeyStore`. Permission refusal uses `Policy`, while disabled factories report
`OperationDisabled`. Mathematical invalidity belongs to signature evidence,
not a fabricated `SignatureInvalid` processing error.
