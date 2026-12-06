# xml-sec-xslt

Opt-in phase and reuse measurements: [runbook](../../docs/xslt-performance.md).

Safe-Rust XSLT 1.0 compiler and runtime for parser-independent XML processing.
The crate is an independent engine: it has no XMLDSig, XMLEnc, key-provider,
filesystem, network, environment, or global registry coupling. Pure EXSLT digest
functions are implemented locally and do not expose or depend on XML-security key
handling.

Compilation produces an immutable `Stylesheet` that can be shared and executed
repeatedly. Callers provide explicit compile/execution budgets and a resolver
contract; `NoResolver` denies external access.

`Resolver::authorize` checks borrowed requests before acquisition and exact resource identities
before cache reuse. It also admits every retained include/import dependency before a compiled
stylesheet starts a new execution. Callers enforce lease expiry, revocation and identity binding
there; the engine never reads an ambient clock to make those decisions. `ResourceAccess::denied`
constructs typed `NotGranted`, `Revoked` or `Expired` refusals (`ErrorKind::Policy`). These failures
are fatal: neither `document()` missing-resource recovery nor `xi:fallback` swallows them.
Permanent in-memory grants can explicitly return `Ok(())`; authorization must not reacquire bytes.
Acquisition must enforce the same grant atomically if permission can change concurrently.

Execution capabilities are explicit through `ExecutionEnvironment`. The default grants a
caller-owned resolver but neither XInclude processing nor ambient clock access. Callers may grant
XInclude with `with_xinclude()` and may inject `FixedClock` for reproducible zero-argument EXSLT
date functions or `SystemClock` for conventional compatibility behavior. XML-security adapters
derive those grants from the operation's single compiled policy rather than exposing a second
policy surface.

The engine implements template matching and precedence, modes, named templates,
variables and parameters, keys, whitespace declarations, decimal formats,
namespace aliases, attribute sets, XSLT instruction execution, result-tree
construction, numbering, sorting, and XML/HTML/text serialization.

XPath node sets retain element, attribute, and namespace identities. Converting a
public `Value` to a string therefore requires the associated `Document`; result-tree
fragments remain owned temporary trees rather than flattened text.

Stylesheet modules and runtime `document()` resources use the same explicit
resolver contract with purpose, base URI, stable resource identity, and byte
budgeting. `ResolveRequest` also carries XInclude `accept` and `accept-language`
preferences without allocating or interpreting transport policy inside the engine.
Both preferences must contain only printable ASCII (XInclude 1.0 section 3.1);
invalid values are fatal before resolution and cannot select fallback content.
The XMLDSig transform adapter remains outside this crate so no XML-security types
enter the reusable engine.

Execution budgets cover internal work, not just output: node-set string traversal,
EXSLT date parsing and URI conversion, and both small and large XPath projections
are metered, including runtime identity paths and optimized result-fragment scans.
Cached stylesheet-function results also charge replay copies, identity resolution,
and node-set growth. `lang()` ancestor visits and `str:align()` Unicode scans consume
their respective XPath and extension work allowances before execution.
`current()` reuses indexed projection identity rather than rescanning sibling lists.
Existing string arguments are borrowed rather than copied for conversion.
Result-fragment string projections are shared immutably across XPath evaluations;
the fragment's tree identity is retained independently. Actual value copies and
node-set/container capacity growth are reserved before allocation. Namespace-axis
and name-function evaluation visit borrowed declarations with shadowing preserved,
without first materializing every in-scope namespace. String construction, number
formatting, set membership, and default numbering also consume work allowances.

Resolver resources are byte-oriented. XML declarations, BOMs, UTF-16/UTF-32 initial
patterns, and explicit resolver encoding metadata are honored without lossy
fallback; unsupported labels and malformed byte sequences are rejected. XML,
HTML, and text output supports registered `encoding_rs` labels, including UTF-8,
UTF-16LE/BE, and ISO-8859-1, with the method-specific escaping or rejection
required for unrepresentable characters.
`Document::parse` accepts trusted, already-decoded Rust text. Untrusted callers use
`Document::parse_with_budget` or `Document::parse_bytes_with_budget` to bound decoded
bytes, semantic nodes, and element depth before arena growth; `Compiler::compile_bytes`
applies the same strict XML byte-decoding boundary used by resolver resources. The
production semantic tree always uses one iterative
lexical-event path, so attacker-controlled document depth cannot select a different
parser implementation. Stylesheet compilation uses a `roxmltree` frontend and
immediately projects it into the engine's owned compiler IR; source documents and
runtime trees do not retain that DOM. The event tokenizer and compiler frontend are
private implementation details and do not define the engine's semantic or encoding
contract.

The crate exposes policy-neutral compile and execution limits. An embedding security protocol
must derive those limits, source-processing permission, and extension permission from one compiled
operation-policy snapshot at its adapter boundary; they are not a second policy domain. The
optional `xml-sec` XSLT adapter derives these grants from its immutable operation policy and
preserves resource and node-set identity through the shared transform pipeline.

## Compatibility oracle

The repository vendors the complete test tree of the libxslt oracle (checked in
CI against the newest libxslt release and against master) and registers all
554 transformations driven by its core, REC/REC2, EXSLT, XSLTMark, DocBook,
multiple-output, XInclude, and xmlspec suites. Every registered case executes
through this engine. Portable output is compared byte-for-byte; comparisons are
normalized only where the donor output is stale or XSLT permits
implementation-defined lexical values. The harness projects donor DTD defaults,
ID and tokenized attributes, entities, and unparsed-entity system identifiers
without granting production code implicit filesystem access.

`files.sha256` accounts for all 2,021 files in the vendored upstream source tree, so
the importer and CI detect fixture omissions and byte drift independently of
engine behavior.

The selected Recommendation corpus consists of all 83 REC/REC2 example invocations
registered by the vendored release, including standalone stylesheets. Its inventory
is checked separately from the other regression suites. This is an explicit
selection of W3C XSLT 1.0 examples, not a complete W3C certification suite.

The combined engine, XMLDSig, negative-path and reciprocal oracle gate is documented
in [XSLT conformance](../../docs/xslt-conformance.md).

Refresh or verify the snapshot from a matching donor checkout with:

```console
LIBXSLT_SOURCE_DIR=/path/to/libxslt cargo run -p xml-sec-tools -- libxslt-fixtures
LIBXSLT_SOURCE_DIR=/path/to/libxslt cargo run -p xml-sec-tools -- libxslt-fixtures --check
```

Run the oracle tests against the test tree of another libxslt checkout, such
as master, without replacing the snapshot:

```console
LIBXSLT_SOURCE_DIR=/path/to/libxslt cargo run -p xml-sec-tools -- libxslt-fixtures --into /tmp/libxslt-corpus
XML_SEC_LIBXSLT_CORPUS=/tmp/libxslt-corpus cargo nextest run -p xml-sec-xslt --test libxslt_oracle
```
