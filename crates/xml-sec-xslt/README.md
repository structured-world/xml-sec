# xml-sec-xslt

An XSLT 1.0 compiler and engine in safe Rust. A stylesheet is compiled once
into an immutable `Stylesheet`, which threads share and apply to any number of
documents. The caller states what each compilation and each transformation may
consume, and supplies every external resource: the engine reads no file, opens
no connection and looks at no environment variable or global registry.

```sh
cargo add xml-sec-xslt
```

```rust
use std::sync::Arc;
use xml_sec_xslt::{
    CompileBudget, Compiler, Document, ExecutionBudget, ExecutionOptions, NoResolver, Parameters,
};

# fn main() -> xml_sec_xslt::Result<()> {
// Stylesheet bytes, imported modules, nesting depth, live memory.
let budget = CompileBudget::new(64 * 1024, 0, 64, 1024 * 1024);
let stylesheet = Compiler::new(Arc::new(NoResolver), budget).compile(
    r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
         <xsl:output method="text"/>
         <xsl:template match="/">Hello, <xsl:value-of select="user/@name"/></xsl:template>
       </xsl:stylesheet>"#,
    None,
)?;

let options = ExecutionOptions {
    budget: ExecutionBudget {
        source_bytes: 64 * 1024,
        external_documents: 0,
        recursion_depth: 64,
        xpath_evaluations: 1_000,
        xpath_operations: 100_000,
        extension_operations: 0,
        pattern_evaluations: 1_000,
        template_applications: 1_000,
        sort_comparisons: 0,
        key_entries: 0,
        result_nodes: 1_000,
        serialized_bytes: 64 * 1024,
        messages: 0,
        owned_bytes: 4 * 1024 * 1024,
    },
    initial_mode: None,
    initial_template: None,
};
let source = Document::parse(r#"<user name="Ada"/>"#, None)?;
let result = stylesheet.execute(&source, &Parameters::new(), Arc::new(NoResolver), options)?;
assert_eq!(result.serialized.bytes, b"Hello, Ada");
# Ok(())
# }
```

Two programs in the package show more:

- `cargo run --example transform`: one stylesheet over several untrusted
  documents, with a parameter, bounded output and the class of each error;
- `cargo run --example resources`: `xsl:import` and `document()` served from
  memory by a resolver, and a resource it refuses.

## What it implements

Template matching and precedence, modes, named templates, variables and
parameters, keys, whitespace declarations, decimal formats, namespace aliases,
attribute sets, numbering, sorting, result-tree construction, XML, HTML and
text output, XInclude, and the EXSLT functions used with XSLT 1.0. EXSLT digest
functions are computed inside the crate.

XPath node sets keep element, attribute and namespace identities, so converting
a public `Value` to a string needs the `Document` it came from. Result-tree
fragments are owned temporary trees, not flattened text.

The engine runs against the complete test tree of libxslt, 554 transformations,
and compares portable output byte for byte; see
[XSLT conformance](https://github.com/structured-world/xml-sec/blob/main/docs/xslt-conformance.md)
for the corpus, its W3C Recommendation examples and the documented differences.

## Untrusted input

`Document::parse` accepts trusted, decoded text. For anything else use
`Document::parse_with_budget` or `Document::parse_bytes_with_budget`, which
bound decoded bytes, nodes, depth, entity expansion and namespace storage before
the corresponding work or allocation. `Compiler::compile_bytes` decodes
stylesheet bytes by the same rules: XML declarations, byte order marks,
UTF-16/UTF-32 initial patterns and the resolver's encoding metadata are honored,
and an unsupported label or a malformed sequence is refused, never replaced.
Output is written in any encoding `encoding_rs` knows, and in UTF-16.

An `ExecutionBudget` covers the engine's internal work, not only its output:
XPath evaluation and node-set traversal, string conversion, sorting, key tables,
extension functions, numbering and live memory. Reaching a limit ends the run
with `Error::Budget`, which names the limit; the stylesheet stays usable.

`Error::kind` gives every failure a stable class.

## Resources and capabilities

A `Resolver` answers for `xsl:include`, `xsl:import`, `document()` and
XInclude. `authorize` is asked before each acquisition, before a cached
resource is used again, and for every module of a compiled stylesheet before a
run starts, so an expired or revoked grant takes effect at once. The engine
reads no clock for this: the resolver checks expiry, revocation and identity.
`ResourceAccess::denied` builds the typed refusal (`NotGranted`, `Revoked` or
`Expired`, `ErrorKind::Policy`). A refusal is fatal: neither the recovery of
`document()` from a missing resource nor `xi:fallback` hides it. When a grant can change
concurrently, `resolve` must enforce it together with the acquisition. A
resolver with permanent grants may return `Ok(())`.

`ResolveRequest` carries the reference, its base URI and the purpose;
`resolved_uri` joins the two as the engine does, so a resolver can look a
resource up by one URI however a stylesheet spells the reference. The request
also carries XInclude's `accept` and `accept-language`. Both must be printable ASCII (XInclude 1.0 section 3.1); any
other value is a fatal error before the resolver is asked.

`ExecutionEnvironment` grants what a run may do besides asking the resolver.
XInclude processing needs `with_xinclude()`; the EXSLT date functions without an
argument need a clock, `FixedClock` for reproducible output or `SystemClock`.

## Relation to `xml-sec`

`xml-sec` depends on this crate for its XMLDSig XSLT transform (feature `xslt`)
and derives the limits, resources and extensions of a run from its operation
policy; an application that uses both has one engine. This
crate depends on no part of it and knows no signature, key or encryption types.

The crate needs the standard library. Its `std` feature, on by default, looks up
document content in randomly seeded hash tables; without it ordered trees take
their place.

## Development

The repository measures the engine's phases and stylesheet reuse; see
[XSLT performance](https://github.com/structured-world/xml-sec/blob/main/docs/xslt-performance.md).

## License

Apache-2.0. The XPath engine and its document tree derive from the MIT-licensed
`sxd-document` and `sxd-xpath`; `LICENSE-THIRD-PARTY` carries their notices.
