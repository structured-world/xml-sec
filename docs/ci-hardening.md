# Required CI Qualification

The required `test` aggregate rejects failed or skipped feature, documentation,
provider/oracle, compatibility-ledger, build, alloc-only, lint, format, fuzz,
dependency/safety and coverage jobs. A green subset is not complete qualification.

## Coverage

Install the current cargo-llvm-cov, cargo-nextest and the Rust toolchain's
`llvm-tools-preview` component. Provision the [isolated SoftHSM harness](crypto-providers.md)
and pinned [XML security](features.md) and [XSLT oracles](xslt-conformance.md), then run:

```sh
PKCS11_MODULE=/absolute/path/to/libsofthsm2.so \
XMLSEC1_PREFIX=/absolute/path/to/xmlsec1-oracle \
  cargo run -p xml-sec-tools -- hardening coverage /absolute/new/evidence-directory
```

`XMLSEC1_PREFIX` names the installed libxmlsec1 oracle: the C programs of the
libxmlsec1-compatible library run against it under coverage.

The evidence directory must be new and outside Cargo build output. All-feature
workspace tests execute with the real isolated token provider. Known lexical
aliases of the shared XSLT, XPath and XML-input sources are remapped by rustc before
coverage instrumentation. LLVM merges their executions against one source;
no file or package is excluded, and no better-looking percentage is selected.
The report check rejects noncanonical or duplicate physical source identities.
Reports explicitly select `--package '*'`; the report command's root-package
default would omit other workspace libraries and tools from the denominator.
LLVM itself enforces at least 85% total line coverage. JSON, LCOV, revision and
toolchain evidence remain available separately from cleaned build artifacts.

Coverage is an executable-line metric, not proof of full branch exploration,
protocol conformance or an independent audit. Separate feature/backend/provider,
negative corpus and fuzz gates remain required. Test, oracle setup, report or
threshold failures stop qualification; they are never accepted as negative cases.

## Dependencies And Native Safety

```sh
cargo run -p xml-sec-tools -- hardening dependencies
cargo run -p xml-sec-tools -- hardening safety
cargo nextest run -p xml-sec-tools
```

The current cargo-deny, which takes `--config` before `check`, checks both the
production and fuzz graphs, including optional features and development dependencies. Vulnerable, unsound and notice advisories
fail under the tool's policy; yanked crates and unapproved git/registry sources
are refused. Every crate must satisfy the licence allow-list in `deny.toml`.
There is no blanket ignore list. Refresh an ignored local lockfile when it
retains a yanked dependency; do not weaken the gate to accept that lock.

The native safety gate lints all workspace library targets with unsafe-code
refusal. Test/benchmark diagnostic allocator probes are not product library
permission to use unsafe. The one exception is the `ffi` module of
`xml-sec-capi`, where C pointers become Rust values: it carries the crate's only
`unsafe_code` expectation, every other module of the crate forbids unsafe code,
and its invariants are recorded in the crate's `SAFETY.md` and qualified by
`xml-sec-tools capi --sanitize` (see the [C API](c-api.md#qualification)).
Native dependencies retain their separate upstream safety and FIPS/module
boundaries; this check is not an audit of external code.

## Packaged Crate

```sh
PKCS11_MODULE=/path/to/libsofthsm2.so \
  cargo run -p xml-sec-tools -- hardening package /new/directory/outside/the/repository
```

The phase packages `xml-sec` with all features and runs every test target from
the unpacked archive, with the xmlsec1 oracle and a disposable token. A test that
reads a sibling package or the donor checkout cannot pass there, so it stays out
of the package through `include` in the root manifest and runs in the workspace.

The packages under test take the XSLT engine from the package staged as
[below](#standalone-xslt-engine), not from crates.io, where the version this core
needs may not be published yet. The phase ends with two new applications outside
the repository, one with the engine alone and one with the engine beside
`xml-sec` and its `xslt` feature. They check the engine's output, a refused
resource and the exact output limit, and that a signature with the XSLT transform
digests the bytes the engine writes. The dependency graph of each must hold one
engine.

### Standalone XSLT Engine

```sh
cargo run -p xml-sec-tools -- xslt-package /new/directory/outside/the/repository
```

`xml-sec` depends on the standalone engine `xml-sec-xslt` for its `xslt` feature.
The engine's sources lie below `src/`, with the XPath engine and XML decoder that
`xml-sec` compiles too, where Cargo cannot package them from the engine's own
directory. The command copies the tracked sources, examples, contract tests and notices into
`source/`, with a manifest derived from the crate's own, and runs `cargo package`
there. Everything after that works on the unpacked archive: its dependency graph
must come from the registry and hold no other package of this repository, its
lints, unit and contract tests, documentation examples and example programs must
pass. The lints and tests run again without default features, where the engine
uses ordered lookup tables instead of hash tables, and the contract tests also run
on the toolchain its `rust-version` names.
The oracle corpus and the tests that read it stay in the repository. The command
publishes nothing: a release tagged `xml-sec-xslt-v<version>` does, with
`publish-crate xml-sec-xslt`, which uploads a package staged the same way.

The release of `xml-sec` waits until crates.io has its engine version, and the
release of `xml-sec-xades` until it has first the engine and then the core.
`structured-signature` has its own version, is released by a
`structured-signature-v<version>` tag and waits for all three. crates.io accepts
the workflow's identity only for a package that already exists, so its owner
uploads the first version of a new package from the release tag, registers the
workflow as its trusted publisher and runs the release job again, which then finds
the version published. After the core is published, the release job builds and runs
the two applications from crates.io alone:

```sh
cargo run -p xml-sec-tools -- xslt-consumer /new/directory/outside/the/repository
```

The command asks for the versions of the checkout, so it fails for a version that
is not published.

## Pedantic Lint

`clippy::pedantic` is part of the workspace lint table in the root
`Cargo.toml`, and every workspace member inherits it with
`[lints] workspace = true`. Locally it reports warnings; every CI lint invocation
denies them with `-D warnings`, so there is no accepted-warning baseline.

No source can opt out of a pedantic lint. The table forbids every pedantic lint
by name, so a local `#[allow]` or `#[expect]` of one is error E0453. A forbidden
group is not enough: rustc lets a member allow override it and only warns
(`forbidden_lint_groups`). The list covers the pedantic group of stable clippy.
One lint stays out of the list: `used_underscore_binding`, which thiserror's
derive allows in its own expansion. The same check rejects any source that
allows it or the whole pedantic group.

```sh
cargo run -p xml-sec-tools -- pedantic-lints stable
cargo nextest run -p xml-sec-tools pedantic_lints
```

The check fails when stable clippy's pedantic group has a lint the list does not
cover, or the list names a lint clippy does not know. The test proves that a
local allow of each listed lint fails, and that a forbidden group alone would
not have.

CI builds, lints and tests with the stable channel only and names no compiler
release; `rust-version` is the declared minimum, and clippy's `incompatible_msrv`
lint keeps standard-library use within it. Only `xslt-package` also runs an older
compiler, the one the packaged engine's `rust-version` declares. The lint matrix of the `ci-blocks`
tool command resolves each feature graph separately: the default,
backend, all-feature, experimental, FIPS and XSLT workspace graphs, plus
library-only minimal graphs for `xmldsig`, `xmldsig-sign`, `xmlenc` and `xslt` on
the differential backend. The alloc-only job lints the separate XML-input crate
without default features, and C14N and XMLDSig verification without `std` for
`thumbv7em-none-eabihf` with each XML backend.

Performance regression reports compare only matching runs and apply no threshold;
see [benchmarks](benchmarks.md#regression-report).

## Grouped Qualification

`cargo run -p xml-sec-tools -- ci-blocks BLOCK` runs one of `core`, `extended`,
`experimental`, or `fips`. These blocks retain separate Cargo invocations for
every feature/backend profile; grouping does not union their features. Builds, lint, tests and doctests share runner and oracle
setup. The XMLenc inventory build still resolves only the core package, and
all-feature tests still require an explicit disposable SoftHSM module.

Documentation and benchmark-contract checks run in their matching feature
blocks. Token-only backend checks share a separate job; corpus provenance runs
with native safety/dependency checks. Coverage, long-running fuzz campaigns,
cross-platform feature checks and independent oracle/performance measurements
remain isolated. The required `build`, `clippy` and `test` checks fail if any
constituent block fails, is cancelled or is skipped; existing required check
names remain unchanged.

Pull-request qualification runs for every base branch, including dependent
branches in a PR stack. Push qualification remains limited to `main`; PR jobs
retain read-only repository permissions.

### Build Reuse

PR fuzz smoke uses three runner blocks: eight ordinary ASan targets share one
compilation, while the external oracle and real FIPS module stay separate.
Scheduled and explicitly dispatched campaigns retain independent target jobs.
Every target keeps its original corpus cache key, mutation allowance, timeout,
reproducer directory and evidence. A failed target stops its block and retains
the failed build; the required fuzz aggregate cannot pass a failed block.

The local `rust-build-cache` action uses explicit compatibility domains rather
than job IDs. Hosted image family is captured from the runner process environment;
OS, architecture, compiler, manifests and compiler environment remain part of
the cache fingerprint. Ordinary jobs read a shared
dependency cache; only the extended Linux matrix block for each compiler saves
it. Each other OS has its own default-feature writer, avoiding competing partial
writers without leaving desktop caches permanently cold. Coverage, alloc-only targets, benchmark,
fuzz harness, ASan and FIPS use separate domains; smoke and optimized campaigns
also remain separate. Scheduled differential qualification has its own writer.
The native xmlsec1 installation, built from upstream's newest release (master's
head in the advisory drift job), is cached separately
by OS image family, architecture, installer/source revision and modern/legacy
capability profile, so a new upstream commit gets a new entry;
the installer still validates its source marker, version and capabilities on a
cache hit. Cache hits never substitute for executing qualification.

Cleanup registers before the cache action, so reverse-order post actions save
dependencies before removing successful build output. Cargo-bin caching is
disabled so upstream cache pruning cannot remove runner-provided Cargo/rustup
shims needed by later post actions. The cache-managed fuzz
and conformance entrypoints leave cleanup to that action; standalone invocations
still clean immediately on success. Failed jobs retain build evidence. XSLT
measurements use a separate temporary target directory and fresh evidence,
so cleaning a measurement does not erase the qualification dependency cache.
Concurrent jobs restore prior caches, not unfinished output from another job in
the same run; sharing does not impose a producer dependency on the critical path.

The XML-oracle block runs both the live XMLDSig/XAdES corpus and XSLT conformance
with their original independent validators and separate evidence artifacts.
Shared mechanisms are resolved as one registry version across ASN.1, PKIX, CMS,
LTV and XAdES. The `shared-pkix` tool command rejects duplicate generations and
path/git substitutes, then independently checks the PKIX and XAdES alloc graphs
on bare-metal and WASM targets. The root package's own alloc-only checks are
separate; see [feature profiles](features.md).

Custom resolvers and other consumers using the exposed shared memory or PKIX
types must upgrade their direct shared dependencies together with xml-sec.
Different coordinated generations are distinct Rust types, even when the
individual method signatures remain unchanged.
