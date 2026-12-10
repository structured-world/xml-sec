# XML Security Policy Profiles

Trusted application code selects a profile; document content never selects one.
Profiles constrain XML Security processing, not complete application protocol
conformance, certificate trust deployment or every XAdES signature level.

| Profile | Contract |
| --- | --- |
| `XmlSecCompatible` | Explicit inbound compatibility permissions, libxmlsec1 reading of XSLT stylesheets and dereferencing of fragments of external resources (`doc.xml#id`); outbound signing remains modern |
| `Modern` | Modern signatures and digests, restricted transforms and authenticated outbound encryption |
| `SecureSaml` | SAML signature placement, restricted references/transforms and explicit authenticated target coverage |
| `WsSecurity` | SOAP Security-header placement and explicit authenticated target coverage |
| `Xades` | Typed, authenticated SignedProperties references and explicit target coverage |
| `XadesExtended` | `Xades` plus the XPath and XPath Filter 2.0 transforms; their references keep transformed-data coverage |
| `XadesConformant` | `XadesExtended` plus verification of every signature ETSI EN 319 132-1 and XMLDSig 1.1 define: SHA-1 based methods and digests (RSA-PSS with SHA-1 as well, never MD5 or RIPEMD-160), RSA and DSA keys from 1024 bits and `KeyValue` keys, and a signing certificate that is itself a trust anchor accepted as trusted (ETSI EN 319 102-1 5.2.6.4 step 1(b)); signing stays modern |
| `LegacyVerify` | Verification only, requiring an auditable, expiring caller authorization |

The strict signature profiles (`Modern`, `WsSecurity`, `Xades`) admit the
enveloped-signature, Base64 and canonicalization transforms; `SecureSaml`
admits only enveloped-signature and exclusive canonicalization (SAML Core
§5.4.4). No modern profile admits XSLT.

The three XAdES profiles are one chain of policy values, not three
mechanisms: `XadesConformant` restricted by the `XadesExtended` policies
compiles to exactly `XadesExtended`, which restricted by the `Xades` policies
compiles to exactly `Xades`. A deployment that needs a point between them
starts from the wider profile and narrows it with layers. A weak algorithm
`XadesConformant` verifies is reported as a fact for the caller's
acceptability assessment (EN 319 102-1 §5.2.8), never as an acceptance of
the signature's purpose.

`PolicyCompiler` composes complete `PolicySet` layers in system, application,
then tenant order. Permissions intersect, strength minima increase, resource
ceilings decrease, and a disabled operation cannot be re-enabled. `None` means
disabled, not unspecified inheritance. Conflicting interpretation modes and
protocol constraints are errors, not an implicit precedence rule.

## Denials

`PolicyCompiler::deny` withdraws named permissions from any profile and the
layers composed so far: transforms, signature and digest methods, key sources
and reference URI classes, in every operation that has them. It is one more
restrictive layer, so it never grants: denying what the profile refuses changes
nothing, and the rest of the profile stays as it was. A profile without a
transform allowlist (it admits every implemented transform) loses exactly the
denied ones. A denied signature method is withdrawn by its URI, in every
parameterization and ahead of the RSA-PSS family grant, without rebuilding
the admitted list, so every other method the profile admitted stays admitted.
`xml-sec-config` reads the same denials from a profile's `deny` table.

```rust
use xml_sec::policy::{Denials, KeySourceKind, PolicyCompileContext, PolicyCompiler, PolicyProfile};
use xml_sec::provider::default_provider;

let denials = Denials {
    transforms: ["http://www.w3.org/2002/06/xmldsig-filter2".into()].into(),
    key_sources: vec![KeySourceKind::KeyValue],
    ..Denials::default()
};
let policies = PolicyCompiler::new(PolicyProfile::XadesConformant, default_provider(), None)?
    .deny(&denials)?
    .compile(&PolicyCompileContext { external_resources: false, target_evidence: true })?;
```

## Key Source Permissions

`KeySourcePolicy` is a typed set of `KeySourceKind` values. The default remains
`KeySourcePolicy::ALL`; use `NONE` to deny every source or construct an explicit
set from an array. Source permission does not establish trust in a key.

```rust
use xml_sec::policy::{KeySourceKind, KeySourcePolicy};

let mut sources = KeySourcePolicy::from([
    KeySourceKind::PresetKey,
    KeySourceKind::KeyName,
    KeySourceKind::X509Data,
]);
sources.remove(KeySourceKind::KeyName);
assert!(sources.contains(KeySourceKind::PresetKey));
assert!(!sources.contains(KeySourceKind::KeyName));
```

This replaces the public Boolean fields in Rust: replace a field read with
`contains(kind)`, an assignment with `set(kind, permitted)`, and explicit
enable/disable assignments with `insert(kind)`/`remove(kind)`. Restrictive
composition uses `intersection` and cannot grant a source absent from either
input. The TOML keys take Boolean values: `preset_key`, `key_name`,
`key_value`, `der_encoded_key_value`, `x509_data`, `key_info_reference`,
`retrieval_method`, and the `KeyValue` child kinds `rsa_key_value`,
`dsa_key_value`, `ec_key_value` and `dh_key_value`. `KeySourcePolicy::ALL`
(the `Modern` and compatibility profiles' default) permits all of them; the
protocol profiles (`SecureSaml`, `WsSecurity` and the XAdES profiles) permit
only `preset_key`, `key_name` and `x509_data`, and `XadesConformant` adds
`key_value` with its child kinds, so a `RetrievalMethod` or
`KeyInfoReference` is refused there.

## Compiling Profiles

```rust
use xml_sec::policy::{PolicyCompileContext, PolicyCompiler, PolicyProfile};
use xml_sec::provider::default_provider;
use xml_sec::xmldsig::VerifyContext;

let provider = default_provider();
let policies = PolicyCompiler::new(PolicyProfile::Modern, provider, None)?
    .compile(&PolicyCompileContext {
        external_resources: false,
        target_evidence: false,
    })?;
let verification = policies.verification().expect("enabled verification").clone();
let verifier = VerifyContext::new().provider(provider).policy(verification);
```

Compilation checks provider capabilities and contradictions before XML work.
The compiler borrows the engine supplied to `new` for its entire lifecycle;
compile context cannot silently substitute another engine.
Content and key-wrap permissions are filtered by the operation's direction:
decryption uses `Decrypt`/`KeyUnwrap`, never outbound capability sets.
Compatibility explicitly grants supported inbound CBC, legacy and extended
methods; it does not turn an absent allowlist into permission or relax outbound
modern permissions.
Explicit RSA-OAEP permissions are checked for every allowed digest/MGF tuple.
When path validation is enabled, exact certificate/CRL signature allowlists
are checked against `VerifyCertificate` capabilities, including parameters.
An empty certificate allowlist denies certificate/CRL signatures; it does not
disable requests using caller-trusted preset keys without certificate resolution.
Each enabled signature operation must retain an implemented canonicalization
method; a reference-only or empty transform set is not a usable compiled policy.
SAML additionally retains its mandatory enveloped transform and this profile's
exclusive canonicalization requirement.
Modern signing and verification retain supported secure parameterized RSA-PSS;
compatibility verification additionally permits supported legacy PSS tuples.
Restrictive layers can narrow that family permission independently of exact methods.
Untrusted XML profile failures return `PolicyViolation::SignatureProfile`, not
the `Configuration` error used for trusted policy compilation.
Compile-context promises do not supply actual resources or target identities:
operations still need caller-provided resource maps, trusted key material and,
for protocol profiles, nonempty expected targets through `verify_request`.
Application checks such as SAML audience, recipient and replay protection remain
the application's responsibility.

The SAML binding requires an `Assertion` root or a defined protocol-message root,
not an arbitrary child sharing a SAML namespace (SAML Core 2.0 §5.4.2).
The extensible `SubjectQuery` root remains supported; validating its derived
schema and other message payloads belongs to the application.
The XAdES binding requires nonempty, ordered `SignedProperties` containers
(ETSI EN 319 132-1 V1.3.1 §4.3.2). It does not validate the contents of individual
qualifying properties or claim a complete XAdES baseline level.

Relaxation uses `authorize_replacement` with `PolicyValidity`: authorization
identity, granting authority, reason and a half-open validity interval. The
application authenticates the grant. Earlier authorization lifetimes still
intersect, so replacement cannot extend a previous grant; operation entry
checks expiry again. No implicit configuration discovery or provider fallback
is performed.

Certificate and CRL processing uses the same immutable resource/trust policy
and selected provider. Caller-supplied UTC facts are request evidence, not a
profile default; see [key management](key-management.md).

Standalone certificate-path validation accepts explicit resource limits through
`verify_x509_certificate_chain_with_resources`; its convenience counterpart uses
the documented default allowance through the same admission path. Both admit every
supplied certificate, CRL and trust anchor against the per-input and shared total
byte limits before parsing, including unused evidence; preflight traversal also
consumes the operation's X.509 work allowance.
The CLI's explicit UTC-facts file is subject to the per-input and shared
external-material byte allowance before buffer growth, alongside certificates
and mapped reference resources; X.509 workspace/work limits also apply.
Built-in certificate and `X509Digest` writers
share the signing operation's certificate account through
`KeyInfoWriter::write_key_info_in_session`, including multi-signature work.
For bounded ingestion before signing, use `from_der_chain_in_session` or
`X509DigestKeyInfoWriter::from_der_in_session` with a caller-owned parsing session.
