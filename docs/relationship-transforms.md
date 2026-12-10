# OPC Relationship Transforms

The XMLDSig algorithm
`http://schemas.openxmlformats.org/package/2006/RelationshipTransform`
selects and normalizes relationships before canonicalization. It supports both
`RelationshipReference SourceId` and `RelationshipsGroupReference SourceType`,
including multiple relationships with the same Type. Selectors form a union.

## Trusted Edition Selection

The edition is an application decision, not a property inferred from XML:

```rust
use xml_sec::policy::{OpcRelationshipEdition, VerificationPolicy};

let mut policy = VerificationPolicy::default();
policy.transforms.opc_relationship_edition = OpcRelationshipEdition::Ecma2012;
```

Pass that policy to `VerifyContext::policy`; select the same edition in
`SigningPolicy` when signing. `DecryptionPolicy` uses the same typed field for
CipherReference transforms. Verification never retries another edition.
For standalone chains, pass the same `VerificationPolicy` snapshot to
`xmldsig::execute_transforms_with_policy`; it enforces transform permissions,
XML allowances and resource limits as well as the edition. `execute_transforms`
uses the default snapshot.

| Contract | Selection | Preparation |
| --- | --- | --- |
| ECMA-376 Part 2 (2012), §13.2.4.24 | Case-sensitive Unicode | Remove Relationship contents and container-edge characters; remove comments |
| ECMA-376 Part 2 (2021), §10.6, library default | ASCII case-insensitive | Remove text and comments; preserve processing instructions |

Both editions order Ids case-sensitively, reject duplicate identifiers, remove
namespace prefixes and unused namespace declarations, and insert an absent
`TargetMode="Internal"`. The CLI selects the 2012 compatibility contract.

## Historical libxmlsec1 Output

`OpcRelationshipEdition::XmlSecHistorical` writes the output older xmlsec
versions digest, which libxmlsec1 master keeps behind
`XMLSEC_DSIG_FLAGS_RELATIONSHIP_LEGACY` (`--relationship-legacy`), so their
signatures verify. It is not an ECMA-376 edition: it serializes the part's
tree instead of normalizing it.

- No markup compatibility processing and no vocabulary check: every element
  and attribute of the part is written, a foreign one by its local name.
- Each text node becomes `<text></text>`, each comment `<comment></comment>`,
  each processing instruction an empty element named by its target; a CDATA
  section is not written, and splits the text around it in two.
- In each list of siblings the other nodes come first, in document order,
  then the selected `Relationship` elements sorted by `Id` (one without an
  `Id` is never selected), with their content.
- An element declares the first namespace it declares as its default; a
  Relationships-namespace `TargetMode` is written unprefixed, and an absent
  one as `TargetMode="Internal"`.
- `Id`, `Type` and the selectors match by local name in any namespace,
  exactly.

The output is written as the inclusive C14N 1.0 of the document libxml2 reads
from it: an attribute keeps a prefix the output never declares, by its
qualified name in no namespace. A comment or instruction outside the root
element would be a second root, which libxmlsec1's parser refuses, and the
transform refuses that part. A node-set input must stand for the whole
document, as libxmlsec1 master requires. A tab or line break in a
relationship `Type` or `Target` stays refused, as in the ECMA editions.

libxmlsec1 requires nothing after the transform. A chain read from XML still
needs inclusive C14N 1.0 next; a chain a caller builds (through
`execute_transforms_with_policy` or the C library) may omit it under this
edition and then gets the octets libxmlsec1 writes: every node in document
order (a comment outside the root included), attributes as written with the
default `TargetMode` last, each element's first declaration even where it
repeats the default in scope, and values escaped with decimal references and
`&gt;`.

A request selects the edition only where the policy lists it in
`request_selections.opc_relationship_editions`; the `XmlSecCompatible`
profile lists it for verification, signing and decryption, the others do not:

```rust
use xml_sec::policy::{OpcRelationshipEdition, VerificationPolicy};

let mut policy = VerificationPolicy::default();
policy.request_selections.opc_relationship_editions =
    [OpcRelationshipEdition::XmlSecHistorical].into();
policy
    .select_opc_relationship_edition(OpcRelationshipEdition::XmlSecHistorical)
    .expect("the policy lists the edition");
```

The C library selects it from either flag, the CLI from `--relationship-legacy`.

`TransformPolicy::relationship_target_mode_semantics` decides how a
`TargetMode` bound to the Relationships namespace (`rel:TargetMode`) is read.
`Specification`, the default, refuses it: the Part 2 schema declares the
`Relationship` attributes unqualified and admits no other attribute. `Libxmlsec1`
reads it as `TargetMode`, an unprefixed `TargetMode` on the same element taking
precedence, and the output carries one unprefixed `TargetMode`. The
`XmlSecCompatible` profile, the C library and the CLI select `Libxmlsec1`.

## Building a Reference

```rust
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::xmldsig::{DigestAlgorithm, ReferenceBuilder, RelationshipSelector, Transform};

let reference = ReferenceBuilder::new(DigestAlgorithm::Sha256)
    .uri("_rels/.rels")
    .transform(Transform::Relationship(vec![
        RelationshipSelector::SourceId("rId1".into()),
        RelationshipSelector::SourceType("urn:example:relationships".into()),
    ]))
    .transform(Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)));
```

Provide external part bytes through the operation's caller-owned resource map and
explicitly permit the URI class in policy. The core performs no filesystem or
network discovery. A canonicalization transform must immediately follow the
Relationship Transform; both editions require inclusive C14N 1.0 with or without
comments (2012 §13.2.4.4; 2021 §10.5.8.2).

The CLI accepts detached reference bytes through explicit mappings:

```sh
xmlsec1 sign --privkey-pem key.pem --url-map:part.rels part.rels --output signed.xml template.xml
xmlsec1 verify --pubkey-pem public.pem --url-map:part.rels part.rels signed.xml
```

The mapping matches the resolved reference URI exactly. Duplicate mappings and
missing URL parameters are rejected. Unmapped references open no file unless
`--enabled-reference-uris` lists `local` or `any`, and never fetch URLs;
per-file and aggregate operation limits bound the bytes read.

MCE processing follows the selected edition, with only the Relationships
application namespace understood. Ignorable and ProcessContent bindings retain
their declaring namespace scope, AlternateContent selects the first understood
Choice or its Fallback. In the 2012 contract, a nested Ignorable declaration resets
inherited ProcessContent for its listed namespaces unless locally overridden
(Part 3:2012 §10.1.1). The 2021 contract uses Part 3:2015 §9.2 instead: matching
ProcessContent declarations on any ancestor remain effective.
The 2012 contract also requires ProcessContent namespaces to appear in Ignorable
on the same element (§10.1.2), and checks MustUnderstand before ignoring encountered
elements and on every Choice/Fallback (§§10.1.3, 10.2.1). The 2021 contract permits
inherited Ignorable for ProcessContent and checks MustUnderstand after ignore and
branch selection (Part 3:2015 §§7.3, 9.4). Contents of unselected branches are not
visited in either edition. MCE attributes on direct AlternateContent children are
validated before any ignore decision, just as on other encountered elements.
`mc:PreserveElements` and `mc:PreserveAttributes` are
unknown attributes in both supported vocabularies (Part 3:2012 §10;
Part 3:2015 §7), not silently ignored preservation requests.
Traversal is iterative and charged to operation limits.

`ResourcePolicy.max_opc_parameter_bytes` bounds cumulative parameter allocations;
`max_opc_workspace_bytes` bounds cumulative normalization workspace;
`max_relationship_source_ids` bounds the `SourceId` selectors of one transform. The
compatibility profiles set it to libxmlsec1's 100 (`XMLSEC_RELATIONSHIP_MAX_SOURCE_IDS`),
which refuses a transform with more; the other profiles bound selection by its
node-filter work instead. `max_relationship_depth` bounds how deep the transform
walks below the part's root (a non-empty child list of the root's children is at
depth 2); the compatibility profiles set it to libxmlsec1's default transform
context `maxDepth` of 16, and the C library narrows it to a context's non-zero
`maxDepth`. Shared XML, node-filter work, and canonical output limits
also apply. Node-set input respects
its visibility mask, a subset included, where libxmlsec1 refuses every set it
does not recognize as the whole document ([migration guide](migration-libxmlsec1.md));
byte input uses the selected XML backend and shared decoder,
including UTF-16. Relationship parts permit only UTF-8 or UTF-16, with declaration
labels limited to `UTF-8` and `UTF-16`, and reject DTDs even when the operation's
generic XML policy permits them (Part 2:2012 §9.1.4; Part 2:2021 §6.2.5).
These restrictions do not narrow other transforms' encoding support.
This transform is not a complete OPC package validator: package
part existence, target resolution, and signature packaging rules remain separate.
Internal Target syntax must be a relative reference; network-path references
are permitted by RFC 3986 §4.2. Determining whether they resolve inside the
same package requires its base pack IRI (2021 §§6.5.2.2-3), which the normalizer
does not receive. Acceptance by this transform does not assert package membership.
External Target syntax is validated before selection as well: relative references
or absolute IRIs are permitted. The 2012 contract also permits format-defined
fragments on absolute targets (§9.3.2.2); the 2021 contract specifies absolute-IRI
without a fragment (§6.5.3.4; RFC 3987 §2.2). Relative references may retain fragments
in either edition. Validation never resolves or fetches the target.
Relationship simple content is removed in both editions; non-whitespace text
in the Relationships container and child elements in Relationship remain invalid.
Selector simple content is permitted and ignored; selection uses only SourceId
or SourceType (2012 D.3; 2021 C.2). Relationship Type must be a complete absolute IRI
(RFC 3987 §2.2), even when unselected; Unicode in its remainder and its lexical spelling
are preserved (2012 §§3, 9.3.2; 2021 §§3.2.8, 6.5.3.4).
An attribute value carrying a tab or a line break is therefore not such an IRI
(RFC 3987 §2.2 has no whitespace) and is refused in every profile; libxmlsec1
accepts it and writes it escaped as a character reference.
Generic SignedInfo and CipherReference execution therefore remain available.
Successful XMLDSig verification is not OPC package conformance: the package
adapter must independently enforce Manifest placement and one Relationship
Transform per package part (2021 §10.5.8.2; 2012 §§13.2.4.7, 13.2.4.23).

The normative editions are available from [Ecma International](https://ecma-international.org/publications-and-standards/standards/ecma-376/).
