# Policy Schema Version 1 Reference

This is the application schema of `xml-sec-config`, not a TOML language version
or a new policy implementation. The [configuration guide](policy-configuration.md)
owns loading, inheritance and effective-output behavior; the
[deployment runbook](deployment.md) explains restrictive rollout. The checked
[sample](examples/policy-v1.toml) is compiled by the documentation gate.

## Document And Operation Tables

`schema_version = 1` and `profiles` are the only root fields. Each
`profiles.NAME` contains exactly one of `base` or `extends` and optional
`verification`, `signing`, `encryption`, `decryption` tables. `base` accepts
`Modern`, `SecureSaml`, `WsSecurity`, `Xades`, `XadesExtended`, `XadesConformant`,
`XmlSecCompatible`, `LegacyVerify`.
`extends` names another profile in the same document. Missing parents and
cycles fail. All profiles are validated, not only the selected one.

A profile may also carry a `deny` table, the permissions it withdraws from what
it inherits without restating the allowlists. Its arrays are `transforms`
(transform and canonicalization URIs), `signature_algorithms` and
`digest_algorithms` (algorithm URIs), `key_sources` (the key-source names below)
and `reference_uri_classes` (`empty`, `same_document`, `external`). Each value
must name something the build knows, so a misspelt denial fails loading. A
denial only withdraws: denying what the profile already refuses changes nothing,
and a child that extends the profile keeps it. A denied signature URI withdraws
the method it names in every parameterization: denying
`http://www.w3.org/2007/05/xmldsig-more#rsa-pss` withdraws every RSA-PSS tuple
(RFC 9231 2.3.10 carries the parameters in the element), whatever
`parameterized_rsa_pss` or an explicit descriptor grants. The effective
settings report the result as `denied_signature_algorithms`.

Each operation optionally accepts `enabled` (boolean). `false` must be the
only field in that operation table. Omission inherits; a child cannot re-enable
a disabled operation. Encryption tables require an encryption-enabled build.

| Field | Applicable operations | Value |
| --- | --- | --- |
| `signature_algorithms` | verify, sign | Algorithm URI array or `"default"`; parameterized RSA-PSS descriptors described below |
| `verify_only_signature_algorithms` | sign | Algorithm URI array: the verify-only methods (SHA-1 and weaker families) that `signature_algorithms` may list for signing; compilation refuses one listed there but not here. Empty by default; layers intersect |
| `denied_signature_algorithms` | verify, sign | Algorithm URI array withdrawn by denials, before any grant; layers unite |
| `digest_algorithms` | verify, sign | Digest URI array or `"default"` |
| `parameterized_rsa_pss` | verify, sign | `ExactOnly`, `SecureSupported`, `Sha1Supported` (also SHA-1, never MD5 or RIPEMD-160), `AllSupported` |
| `signature_constraints` | verify, sign | `General`, `Saml`, `WsSecurity`, `Xades` |
| `ecdsa_signature_value_encoding` | verify, sign | `XmlDsig`, `XmlSecAsn1Der` |
| `rsa_pkcs1_digest_info` | verify | `NullParameters` (RFC 8017 section 9.2, the default) or `AbsentParametersAccepted`: an RSASSA-PKCS1-v1_5 `DigestInfo` that omits the digest algorithm's parameters is also accepted, the rest being the exact DER encoding of the digest; only the built-in backends check that form. Both layers must accept it |
| `manifest_processing` | verify, sign | `Ignore`, `Process` |
| `request_selections` | verify, sign, decrypt | Table of arrays a request may select in place of the policy's value: `same_document_id_semantics` (`Specification`, `XmlSecBarename`, `XmlSecVisa3d`), `ecdsa_signature_value_encodings` (`XmlDsig`, `XmlSecAsn1Der`), `rsa_pkcs1_digest_infos` (`NullParameters`, `AbsentParametersAccepted`; verification only), `manifest_processing` (`Ignore`, `Process`), `opc_relationship_editions` (`Ecma2012`, `Ecma2021`, `XmlSecHistorical`; the only field of the `decryption` table). Layers intersect; fewer values is restrictive |
| `detached_digest_attestation` | verify | `Forbidden`, `Accepted` |
| `timestamp_token_encoding` | verify | `Declared`, `Ber` |
| `xades_syntax` | verify | `En319132` (ETSI EN 319 132-1 only), `WithTs101903V122` (also ETSI TS 101 903 V1.2.2 qualifying properties and their `SignedProperties` reference type), `WithHistoricalVocabularies` (also TS 101 903 V1.1.1 and the TS 103 171 profile of V1.3.2, which an operation names explicitly). `XadesConformant` reads EN 319 132-1 and V1.2.2; the other profiles use EN 319 132-1. A syntax is read only where every layer reads it |
| `hmac` | verify, sign | `minimum_key_bits`, `minimum_output_bits` (nonnegative integers) |
| `uris` | all | Nested table below |
| `transforms` | verify, sign, decrypt | Nested table below |
| `key_trust`, `key_sources` | verify | Nested tables below |
| `rsa_keys` | sign, encrypt, decrypt | `minimum_modulus_bits` (nonnegative integer) |
| `dsa_keys` | sign | `minimum_modulus_bits` (nonnegative integer) |
| `data_algorithms` | encrypt, decrypt | Content-algorithm URI array or `"default"` |
| `key_transport_algorithms` | encrypt, decrypt | Key-transport URI array or `"default"` |
| `key_wrap_algorithms` | encrypt, decrypt | Key-wrap URI array or `"default"` |
| `oaep_digests` | encrypt, decrypt | OAEP digest URI array or `"default"` |
| `reference_list_association` | decrypt | `Required` (XML Encryption 1.1 section 3.6, the default): a key whose `ReferenceList` names only other objects is not used; `Preferred`: it is used when no key source the lists allow yields a key, or when none of the keys they yield decrypts authenticated content, as libxmlsec1 skips the list; at a nested key-wrap level it is used only when no nested key the lists allow unwraps the key, and a later content failure does not return to it. The C library offers only the key of the first `KeyInfo` child that yields one, as libxmlsec1 does, so under `Preferred` a later listed child does not come before it; under `Required` it passes over a key whose list does not name what is decrypted and goes on to the next child. `XmlSecCompatible` selects `Preferred`; composition keeps `Required` when either layer selects it |
| `key_establishment`, `xml`, `resources`, `validity` | all | Nested settings below |

Names and enum spellings are case-sensitive. URI arrays contain exact public
algorithm URIs from the [signature](xmldsig.md), [encryption](xmlenc.md) and
[provider](crypto-providers.md) contracts, not display names. Empty arrays deny
all selections. `"default"` maps to the typed field's `None` semantics, not
permission for every algorithm. Omission inherits rather than resetting a field.
Duplicate selections, unknown fields and fields in the wrong operation fail.
Numeric shape alone is insufficient: compilation also enforces hard ceilings,
minima, feature/provider availability and cross-field consistency.

## URI And Transform Tables

`uris` accepts `references`, `retrieval_methods`, `key_info_references`, each
an array containing any distinct subset of `"empty"`, `"same-document"`,
`"external"`, `"local"`, `"remote"`. `"local"` admits external URIs naming a
local file (a `file:` URI with no authority or the `localhost` one, or one
without a scheme), `"remote"` those with any other scheme or a `file:` URI
naming another host (RFC 8089), and `"external"` both. The location is that of the URI as
resolved against its XML Base, so a relative URI under a remote `xml:base` is
remote, for references and key references alike. On Windows a path a UNC
network share would resolve is remote too; whether `%5C` or `%2F` in a URI
without a scheme counts as a separator depends on how the caller's reader opens
it, which the operation's request states (`PlainPathReading`, percent-decoded
by default; the `xmlsec1` command opens such names as written). An empty array denies every URI class. External permission does
not create a resolver, resource map or network access. In the `encryption`
table, `references` bounds a resource an encryption reads by URI and the other
two bound the key references of its key.

`uris.stylesheet_resources` bounds what an XSLT stylesheet may read through
`xsl:import`, `xsl:include` and `document()`. It accepts only `"local"`,
`"remote"` and `"external"`, since a stylesheet reads only external resources.
Every base profile leaves it `[]`, so a stylesheet reads nothing, and a layer
only narrows it: the grant comes from a policy built in code, as the libxmlsec1
library's own policy grants both locations. A granted read still needs a
resource source in the request and is charged to the operation's
external-resource budgets.

| `transforms` field | Value |
| --- | --- |
| `allowed_algorithms` | Exact transform-URI array or `"default"` (every implemented and caller transform) |
| `denied_algorithms` | Transform-URI array refused whatever `allowed_algorithms` admits; a `deny` table's `transforms` add to it |
| `xpath_here_semantics` | `Specification`, `XmlSecLegacy` |
| `same_document_id_semantics` | `Specification`, `XmlSecBarename`, `XmlSecVisa3d` |
| `external_resource_fragments` | `Refuse`, `Dereference` |
| `opc_relationship_edition` | `Ecma2012`, `Ecma2021`, `XmlSecHistorical` |
| `relationship_target_mode_semantics` | `Specification`, `Libxmlsec1` |
| `xslt_stylesheet_semantics` | `Specification`, `Libxmlsec1` |
| `empty_digest_input` | `Accept`, `Refuse` |
| `generated_canonicalization` | `ExplicitExclusiveC14n`, `Implicit` |

These interpretation choices are not ordered security levels. Restrictive
composition rejects incompatible modes rather than selecting the last value.
`generated_canonicalization` belongs to the `signing.transforms` table alone,
since only signing generates a transform; the other tables refuse it as a
schema error. `ExplicitExclusiveC14n`, which every named profile selects,
writes an Exclusive C14N `Transform` into a Reference whose chain ends in a
node set; `Implicit` writes nothing and leaves the node set to the Canonical
XML 1.0 conversion every verifier applies, as libxmlsec1 signs. A layer
restates its base's choice, so `Implicit` is reached only through a policy
built in code.
`empty_digest_input` and `external_resource_fragments` are the exceptions:
they are restrictions, so a layer that refuses to digest a Reference whose
transforms produce no octets, or refuses a fragment selecting part of an
external resource (`doc.xml#id`), keeps refusing it whatever another layer
says. `Dereference` parses the caller-supplied resource under the operation's
XML input policy and parse work budget and selects the fragment in it as a
same-document fragment selects; the compatibility profiles select it, as
libxmlsec1 dereferences such fragments, and every other profile refuses them.

## Key Trust And Sources

`key_sources` accepts booleans `preset_key`, `key_name`, `key_value`,
`der_encoded_key_value`, `x509_data`, `key_info_reference`, `retrieval_method`
(the key material a `RetrievalMethod` names, checked again as the source it
retrieves), and the `KeyValue` child kinds `rsa_key_value`, `dsa_key_value`,
`ec_key_value`, `dh_key_value`: a `KeyValue` is read only when it and its
child's kind are both permitted. A source permission
does not itself establish trust or supply a key. `skip_disabled` (default
`false`) reads a document's source that is not permitted as absent, as
libxmlsec1 reads only the key data it enables, instead of refusing the
operation; layers skip only when every layer skips.

| `key_trust` field | Value |
| --- | --- |
| `mode` | `RequireTrustedKey`, `CryptographicOnly` |
| `verify_x509_chains`, `check_crls` | Boolean |
| `max_x509_chain_depth`, `max_x509_candidate_paths` | Nonnegative integer |
| `rsa_keys`, `dsa_keys` | Tables with `minimum_modulus_bits` |
| `allowed_legacy_signature_algorithms` | Exact signature-URI/descriptor array |
| `parameterized_rsa_pss` | `ExactOnly`, `SecureSupported`, `Sha1Supported`, `AllSupported` |
| `certificate_signature_algorithms` | `"default"`, `"AllSupported"`, or descriptor array |
| `ocsp_cert_id_digests` | Digest URI array or `"default"` |
| `ocsp_responder_by_key` | `Accepted`, `Refused` |
| `allowed_extended_key_usages` | Purpose array, described below |
| `verification_time` | `"system"` or explicit timestamp below |
| `unknown_x509_certificate` | `References`, `Libxmlsec1` |
| `trust_anchor_signer` | `Validated`, `Accepted` |
| `validity_model` | `Shell`, `Chain` |
| `crl_issuer_anchor` | `SameAsTarget`, `AnyTrusted` |

`validity_model` is the validity model ETSI EN 319 102-1 V1.4.1 5.2.6.4 step 4
lets the X.509 validation constraints select. `Shell` (RFC 5280 6.1.3(a)(2))
holds every certificate of the path, the configured anchor included, to the
validation time. `Chain` (Common PKI v2.0 Part 9 section 6) holds each issuer,
the anchor included, to the issuance of its subordinate: the subordinate's
`DateOfCertGen` or, without it, its `notBefore`; a revocation of an issuer
after that issuance counts only when its reason is unstated, a compromise or a
hold. The signing certificate is held to the validation time under both. The
models are incomparable, so layers must select the same one, and a change of
either kind is reported as relaxing. Every profile selects `Shell`.

`crl_issuer_anchor` decides where the path of a CRL's issuer ends when another
certificate than the one in the validated path signed the CRL, as after a CA
key rollover. `SameAsTarget` (RFC 5280 6.3.3(f)) requires the trust anchor of
the validated path, by name and key; `AnyTrusted` takes any configured anchor.
Neither is narrower, so layers must select the same one, and a change of either
kind is reported as relaxing. The libxmlsec1-compatible profiles select
`AnyTrusted`, every other profile `SameAsTarget`.

`ocsp_cert_id_digests` and `ocsp_responder_by_key` govern the hashes that name
certificates in an OCSP response. The first lists those a `CertID` may name the
issuer with (RFC 6960 4.1.1); the responder chooses among them. The second
decides whether a response may name its responder by key (`byKey`, 4.2.1), for
which SHA-1 is the only hash there is. Both select a certificate and protect no
content, so they are independent of `digest_algorithms`, which governs signed
data and timestamps.

A response that needs a refused hash gives no status. A validation decision
goes on without one that the document carries; for one that the application
supplies, and in a check of the XAdES level, the refusal is the outcome. The
check of a level applies each setting to its own hash. A validation decision
computes both with one digest and cannot tell what a SHA-1 hash is for, so
there SHA-1 needs both settings to permit it.

`"default"` admits every digest but those a verification always has to list,
such as MD5; an empty array refuses every response. Layers intersect the list
and accept `byKey` only when each of them does. A denied digest leaves the
list, and denying SHA-1 also refuses `byKey`. `XadesConformant` and the
libxmlsec1-compatible profiles admit SHA-1 and `byKey`; the other named
profiles admit neither.

`trust_anchor_signer` decides a signing certificate that is itself a
configured trust anchor (ETSI EN 319 102-1 V1.4.1 5.2.6.4 step 1):
`Validated` checks it as the one-certificate path it forms, its validity
period included; `Accepted` passes it as trusted, as step 1(b) permits. It is
a permission, so a layer composes it restrictively: `Accepted` survives only
where every layer accepts. `XadesConformant` accepts; every other profile
validates.

`unknown_x509_certificate` is an interpretation, composed like the transform
semantics: it decides which `X509Data` children a lookup that stops on an
unknown certificate refuses. `References` refuses only a child naming a
certificate no store holds, as libxmlsec1 documents its flag; `Libxmlsec1`
refuses any child that yields no certificate, an `X509CRL` included, as its
implementation does. The libxmlsec1-compatible profiles select `Libxmlsec1`.

An extended purpose is `ServerAuth`, `ClientAuth`, `CodeSigning`,
`EmailProtection`, `TimeStamping`, `OcspSigning`, or an array of nonnegative
OID arcs. An arc may be an integer or a decimal string when needed to express
its full unsigned width. Core validation still checks the OID/purpose contract.

Certificate/CRL descriptors use `kind = "Dsa"`, `"RsaPkcs1v15"` or `"Ecdsa"`
with `digest` URI; `"RsaPss"` additionally requires `mgf_digest` and `salt_len`;
`"Ed25519"` and `"Ed448"` have no additional fields. `"PostQuantum"` requires
`uri` naming a supported pure PQ signature. Extraneous fields are rejected.
The certificate allowlist is independent of XML signature permissions.

A parameterized XML RSA-PSS selection is an inline table with exactly `uri`,
`digest`, `mgf_digest`, `salt_len`. `uri` must resolve to parameterized RSA-PSS;
the digests are exact URIs and salt length is a nonnegative integer. Fields
cannot override a fixed-method URI's semantics.

## Key Establishment

| Field | Value |
| --- | --- |
| `agreement_algorithms`, `derivation_algorithms`, `digest_algorithms` | Applicable URI array or `"default"` |
| `encapsulation_algorithms` | KEM URI array; no `"default"` shorthand |
| `kem_content_authentication` | `RequireAuthenticatedCipher`, `ExternalAuthenticated` |
| `kem_signature_trust` | `RequireCryptographicOnly`, `AcceptRecipientKey` |
| `max_encapsulation_operations`, `max_hash_blocks`, `max_owned_bytes` | Nonnegative integer |
| `max_dh_modulus_bits`, `minimum_dh_modulus_bits`, `minimum_dh_subgroup_bits`, `max_modular_work` | Nonnegative integer |

Every named profile states these sets explicitly, so the effective output
lists them and a layer narrows them element by element. Outbound operations
(signing, encryption) admit ECDH-ES, X25519 and X448 with `ConcatKDF`, HKDF or
PBKDF2 over SHA-2 in every profile. Inbound operations (verification,
decryption) admit the same, except `XmlSecCompatible`, whose ceiling adds what
libxmlsec1 agrees and derives with: DH-ES, and SHA-1 and SHA-3 KDF digests. A layer switches any of them off by listing the rest; none of the
profiles admits the XML Encryption 1.0 `xmlenc#dh` agreement.

`ExternalAuthenticated` asserts a caller-owned authenticity boundary; it does
not implement that authenticator or turn CBC padding into key confirmation.
The selected provider and immutable operation allowance still govern execution.
`AcceptRecipientKey` lets a verification that requires a trusted key take a
KEM/HMAC signature, the recipient key standing for that trust; the result still
establishes no sender identity. The inbound operations of `XmlSecCompatible`
(verification and decryption) and the verification of `LegacyVerify` admit the
ML-KEM parameter sets the provider supports with `ExternalAuthenticated` and
`AcceptRecipientKey`, as libxmlsec1 behaves; outbound operations and the other
profiles admit no KEM and keep both defaults. Composition keeps the stricter
value of each.

## XML And Resource Tables

`xml` accepts boolean `allow_internal_dtd`, which grants neither external DTD
loading nor network discovery, and `key_names`: `Specification` (the default)
reads `KeyName`, `CarriedKeyName`, `DerivedKeyName` and `MasterKeyName` with
significant white space, as XMLDSig 1.1 section 4.5.1 and XML Encryption 1.1
sections 3.5.1 and 3.5.2 require; `Libxmlsec1` first removes leading and
trailing white space, as libxmlsec1 does. Layers must agree on `key_names`.

`xml.x509_name_syntax` names the syntax `X509SubjectName` and
`X509IssuerName` lookup identifiers are read in: `Rfc4514` (the default) reads
the RFC 4514 string form XMLDSig 1.1 section 4.5.4.1 recommends, with XML
formatting white space at the ends and around `,` and `+`; `XmlSec` also
accepts what libxmlsec1 reads (white space before `=`, quoted values, `;` as a
character of the value) and keeps accepting the tab or line feed after a
separator that libxmlsec1 refuses; `EuDss` reads as EU DSS does, through
Java's `X500Principal`, which also accepts the RFC 1779 forms (`;` as a
separator, quoted values, the `OID.` prefix, white space around `=`). The `XmlSecCompatible` and `LegacyVerify` bases select `XmlSec`;
layers must agree on `x509_name_syntax`.

`xml.dh_key_value_group` decides which `DHKeyValue` domain components travel
together: `Specification` (the default) keeps `P`, `Q` and `Generator` one
optional sequence, as XML Encryption 1.1 section 5.6.1 defines it;
`Libxmlsec1` keeps `P` and `Generator` together and reads `Q` as optional, as
PKCS#3 domain parameters carry none. An agreement's group and subgroup order
stay those of the local key: a peer value without `Q` must match its `P` and
`Generator`, and a `Q` it carries must match its order. The `XmlSecCompatible`
and `LegacyVerify` bases select `Libxmlsec1`; layers must agree on
`dh_key_value_group`.

`xml.empty_x509_values` decides what an empty `X509Certificate`, `X509CRL`,
`X509SKI` or `X509Digest` is, and an `X509IssuerSerial` with an empty
`X509IssuerName` or `X509SerialNumber`: `Refuse` (the default) refuses it, as
XMLDSig 1.1 section 4.5.4 gives each a value; `Ignore` skips it as an absent
value, as libxmlsec1 does, so an `X509Data` holding nothing else names no
certificate. The `XmlSecCompatible` and `LegacyVerify` bases select
`Ignore`; composition keeps `Refuse` when either layer selects it.

`xml.absent_prefix_list` decides what an Exclusive C14N `InclusiveNamespaces`
without an unqualified `PrefixList` attribute is, in a transform, a
`CanonicalizationMethod` or a replayed timestamp method: `Refuse` (the default)
refuses it, as the Exclusive C14N DTD declares `PrefixList` `#REQUIRED` and
section 4 describes the parameter as the element carrying that attribute;
`NoPrefix` reads it as an empty `PrefixList`, as libxmlsec1 does. A
`PrefixList` in a namespace is no `PrefixList`. The `XmlSecCompatible` and
`LegacyVerify` bases select `NoPrefix` for every operation; composition keeps
`Refuse` when either layer selects it.

`xml.streaming_source_replay` decides whether a streaming operation may read
its document from the source a second time, when bytes are needed again that are
over `max_streamed_prefix_bytes`: what precedes the end of a signature, or what
follows the change in a staged document that is signed or encrypted. Decryption
never reads its source again:
`Forbid` (the default of every base) refuses the document; `AllowOnce` permits
one repeated read of a source the caller declares rereadable. Composition keeps
`Forbid` when either layer selects it, so a configuration cannot grant the
second read; the application grants it in the typed policy it builds.

Every `resources` value is a nonnegative integer. Field names and units follow
the public `ResourcePolicy`; they are maxima, not evidence that a deployment can
raise a hard safety ceiling. Their complete names are grouped here for lookup:

| Area | Fields |
| --- | --- |
| XML | `max_xml_nodes`, `max_xml_depth`, `max_xml_namespace_bindings`, `max_xml_document_bytes`, `max_xml_parse_work_bytes` |
| Streamed XML | `max_streamed_document_bytes`, `max_streaming_work_bytes`, `max_streamed_markup_bytes`, `max_streamed_prefix_bytes`, `max_streamed_element_bytes`, `max_decryption_storage_bytes` |
| References | `max_references`, `max_signatures`, `max_transforms_per_reference`, `max_xml_base_components`, `max_xml_base_resolution_bytes`, `max_canonicalized_bytes` |
| External bytes | `max_external_resource_bytes`, `max_external_resource_total_bytes` |
| Streamed detached payloads | `max_detached_payload_bytes`, `max_detached_payload_total_bytes` |
| Encryption | `max_encryption_plaintext_bytes`, `max_encryption_recipients`, `max_encryption_references`, `max_encryption_metadata_bytes` |
| Keys and certificates | `max_key_candidates`, `max_x509_work`, `max_x509_workspace_bytes`, `max_key_import_kdf_work`, `max_key_import_kdf_memory_bytes`, `max_key_info_reference_depth`, `max_key_info_children`, `max_x509_data_children` |
| Base64 | `max_base64_transform_input_bytes`, `max_base64_transform_output_bytes` |
| Integers as digits | `max_big_integer_bytes`, `max_big_integer_text_bytes` |
| XPath | `max_xpath_expressions`, `max_xpath_expression_bytes`, `max_xpath_expression_complexity`, `max_xpath_context_evaluations`, `max_xpath_evaluation_work`, `max_xpath_mirror_string_bytes`, `max_xpath_string_work_bytes`, `max_xpath_namespace_bindings`, `max_xpath_namespace_bytes`, `max_xpath_filters` |
| Node sets | `max_node_set_filter_work`, `max_node_set_entries`, `max_node_set_owned_string_bytes`, `max_node_set_cumulative_owned_string_bytes` |
| OPC | `max_opc_parameter_bytes`, `max_opc_workspace_bytes`, `max_relationship_source_ids`, `max_relationship_depth` |
| XSLT | `max_xslt_work`, `max_xslt_workspace_bytes`, `max_xslt_output_bytes`, `max_xslt_recursion_depth` |

Use `policy show-effective` to inspect every inherited value under the actual
provider and feature build, rather than copying a default table that can drift.
Source-byte, workspace and work budgets are separate dimensions. They remain
cumulative through nested references, recipients and retries.

`max_xml_document_bytes`, `max_xml_nodes` and `max_xml_parse_work_bytes` bound
XML that becomes a tree. An operation that reads its document in one pass makes
trees only of the signature, of the encrypted data with its keys and of a
plaintext that it holds in memory, so lowering these three fields does not bound
the document it reads. Nor do they bound the plaintext of a decryption with storage,
which is checked as XML while it is read: `max_encryption_plaintext_bytes`,
`max_streaming_work_bytes` and `max_decryption_storage_bytes` do. The document
is bounded by `max_streamed_document_bytes`, and the total work on it by
`max_streaming_work_bytes`: every reading, decoding, canonicalization, digest
and encryption of a byte counts, so a document signed as a whole takes about
five times its length.

`max_encryption_plaintext_bytes` is 12 MiB minus 32 bytes in every base. It may
be raised for documents read in one pass, up to the ceiling of
`max_streamed_document_bytes` (1 TiB, less on 32-bit targets). It bounds the
length of the content and reserves no memory. An operation that holds the
plaintext whole refuses more than 12 MiB minus 32 bytes whatever the value, so
[make sure](xmlenc.md#documents-read-in-one-pass) that the recipients can
decrypt longer content before raising the field for encryption.

`max_decryption_storage_bytes` bounds what a decryption with storage keeps in
the three stores of its caller together. It is 2 TiB in every base, less on
32-bit targets, which holds any document that may be read: lower it to the room
that the storage of a deployment has.

## Validity And Time

`validity = "none"` is valid only without an inherited authorization. Otherwise
`validity` is a table with `authorization_id`, `authority`, `reason`,
`not_before`, `expires_at`. Metadata must match the authenticated grant passed
by the application; config cannot create or change authority. Child intervals
can restrict but cannot extend the inherited half-open grant interval.

A timestamp is signed Unix seconds or `{ seconds = -1, nanoseconds = 500000000 }`.
`nanoseconds` is in `0..1000000000`; that example means half a second before
the epoch. Both fields are mandatory in table form. Effective output uses this
exact form; operating-system representability still applies. `"system"` is
supported only by `key_trust.verification_time`, not grant boundaries.
These timestamps are not a leap-second table or civil-time conversion service;
UTC evidence is separate [request context](key-management.md).

## Error And Rollout Contract

Unknown schema versions, syntax/type errors, unknown/inapplicable fields,
duplicate selections, contradictory semantics, unavailable capabilities and
unauthorized relaxations fail before XML execution. Loading is bounded by
explicit `LoadLimits`, not XML budgets. No config discovery, environment read,
watcher, key loading or implicit provider selection occurs.

`show-effective` emits complete deterministic policy, not keys or request bytes.
`diff` classifies effective changes; a successful command does not mean every
change is restrictive. Inspect the classifications and authenticate any approved
relaxation before applying a replacement. See the [deployment runbook](deployment.md).

## Documents Across Builds

Version 1 gains fields and values as the typed policy gains settings, without a
new schema version. A build reads a document only if it knows every field in it
and every value those fields hold, such as a mode name or an algorithm URI: an
older build refuses a field or a value added later, because it cannot enforce
the setting, and publishes nothing. A document whose fields and values the older
build all knows is read by both.

`max_references` bounds the references of a signature. A build that knows
`max_encryption_references` bounds an XML Encryption `ReferenceList` by that
field alone, where an older build used `max_references`. A profile that lowered
`max_references` to bound those lists too must also set
`max_encryption_references`; otherwise the inherited limit applies to them.

In the same way, a build that knows `key_trust.ocsp_cert_id_digests` and
`key_trust.ocsp_responder_by_key` admits the hashes of OCSP identification by
those fields alone, where an older build used
`verification.digest_algorithms`. A profile that narrowed the latter to refuse
such a hash in OCSP responses too must also narrow the former two, or name the
digest in `deny`.

The effective output names every setting of the build that wrote it, so an older
build refuses it when the newer one added a setting, even if the source document
does not mention it. It is a report and a round trip for that build, not an
interchange format between builds. Deploy and keep the source document, and
compile it with each build; before rolling a build back, check with `policy
check` of the older build that it reads the source document.
