# libxmlsec1 compatibility ledger

The machine-readable ledger at
[`compatibility/libxmlsec1.json`](../compatibility/libxmlsec1.json)
is the compatibility baseline for two builds of libxmlsec1: its newest release
and upstream master's head. No commit is stored: each CI job resolves the
newest `xmlsec_*` release tag or master's head when it starts
(`xml-sec-tools oracle-revisions release` or `main` prints them) and uses
that one commit for its checkout, its cache and its oracle build. Jobs resolve
independently, so a release published while a run is in progress can reach
its later jobs only. The ledger
records the version upstream's `configure.ac` declares in each build. An item
both builds declare alike is one entry; an item one build declares differently
or alone carries `only_in` (`release` or `master`) and names a reviewed
`divergence` (see [two builds](#two-builds)). The required CI jobs check the
ledger against the release, the advisory `upstream master drift` job against
master. It inventories the public surface:

- installed headers (including configured template values), exported functions
  and variables, the functions libxmlsec1 exports for its crypto backends from
  headers it does not install (`src/*.h`, kind `internal-export`), every
  conditional macro definition, compiler-provided build
  defines, typedef aliases, public enums, structure layouts, callbacks, class
  IDs, complete registry families, and the exact nested preprocessor branch
  path controlling every header item;
- generic and crypto-backend-specific APIs;
- algorithm and key-data URI constants, the value of every other exported
  string (element names and namespaces of the wire format, kind
  `wire-string`), and key serialization formats;
- `xmlsec1` CLI commands, typed option definitions (including aliases, argument
  syntax, topic availability, value types, and flags), and exit statuses;
- top-level upstream conformance and interoperability test families.

The companion behavioral ledger at
[`compatibility/libxmlsec1-behavior.json`](../compatibility/libxmlsec1-behavior.json)
tracks operation semantics that a declaration inventory cannot express: XPath
`here()` bindings, direct Visa3D ID lookup, ASN.1 ECDSA framing, implicit
adapters, URI identity, ID registration, signature selection, Manifest status,
error classification, callback order, mutable context state, and DOM mutation.
Every entry identifies its typed policy, request, CLI, or future C-boundary
control and references both positive and negative tests. Donor source anchors
are resolved to exact lines during generation. Ambiguous or missing anchors,
missing categories, incomplete controls, and stale test names fail generation.
Positive and negative evidence entries are behavioral assertions rather than a
requirement for separate test executables. A differential test may support both
lists when distinct descriptions identify the accepted and rejected outcomes;
an identical assertion repeated within either list or across both lists is
rejected as duplicate evidence.
Evidence declarations are parsed as Rust items and must be unconditional,
non-ignored `#[test]` functions with ordinary assertion semantics; syntax inside
comments or literals and tests behind `cfg`, `cfg_attr`, `ignore`, or
`should_panic` cannot certify ledger behavior. The normal module-level
`#[cfg(test)]` harness boundary is the sole permitted condition.
Context, callback, and in-place libxml2 mutation behavior is deliberately
classified as future C compatibility work rather than being attributed to the
owned native Rust API. A test-only C probe is compiled through the oracle's
`xmlsec1-config` and measures success, invalid-result, callback-abort, retained
reference state, pre-execution callback order, `userData` propagation, and
signing-mutation state; libxmlsec1 remains absent from the product runtime.

The ledger is an honest parity map, not a blanket compatibility claim. Every
item references one entry in the top-level `classifications` table, which owns
the outcome, rationale, and evidence reference without repeating that metadata
for thousands of items:

| Outcome | Meaning |
|---|---|
| `exact` | The relevant public contract, representation, and behavior match libxmlsec1 without a compatibility caveat. Reserved until an item satisfies that complete contract. |
| `source-compatible` | Existing libxmlsec1 source can use the compatibility surface without call-site changes, while binary ABI identity is not implied. Reserved until the generic source tier gate passes for the item. |
| `behavior-compatible` | The native Rust API implements the wire behavior and has repository test coverage. |
| `compatibility-profile-only` | The behavior exists but requires an explicit compatibility policy, normally for a legacy algorithm. |
| `provider-limited` | The Rust provider abstraction implements the corresponding cryptographic transform, whose URI the native API claims, but not the backend-specific C symbol; from C the generic klass identity runs it. For a CLI option: implemented for the formats and algorithms the provider offers. |
| `binary-abi-incompatible` | The item belongs to libxmlsec1's generic C source/ABI surface and the libxmlsec1-compatible library implements it (a declared function is exported, a klass identity resolves to a klass), but no C tier is claimed yet. |
| `intentionally-unsupported` | The item is deliberately excluded, with the reason in its classification: the backend-specific headers, the functions that read a file or take a libxml2 parser context, the internal exports of libxmlsec1's crypto libraries, the key formats and CLI options that name a crypto library's own key source, and the release identifiers and declarations master replaced or removed. |
| `planned` | The item is a visible parity target and is not implemented yet: the core refuses the URI, the library does not export the function or its klass getter returns null, no command accepts the option. |

A planned donor test family may reference executable corpus evidence. This
means every vector is imported, run, and assigned an exact current outcome; it
does not promote the family to behavior-compatible while any vector still
depends on a planned algorithm or transform.

The classification source is
[`compatibility/libxmlsec1-rules.json`](../compatibility/libxmlsec1-rules.json).
Rules are evaluated in order, and every rule names the items it covers: there
is no catch-all rule for the algorithm URIs, the CLI options, the key formats
or the registry functions, so a new upstream item of those kinds fails
generation until it is classified. A rule that matches nothing fails
generation, as does an extracted item without a rule or evidence reference.

A classification follows what the code does, and the ledger tests fail when
it does not: an item classified planned or intentionally unsupported must not
be offered, and an offered item must have a behavior outcome. Offered means a
core parser or reader accepts the URI, or a klass the C library registers
carries it; the library's ABI snapshot exports the function, or the klass
getter returns a klass (a declaration only Windows builds have is judged by
the Windows snapshot); a command of the `xmlsec1` binary accepts the option
(its command option lists are what it implements); the C key loader loads the
key format. The C library's half of the checks runs in its own crate
(`xml-sec-xmlsec1`, `ffi::ledger`), against its initialized klass registry and
key loader. Declaration extraction is comment-, literal-, and nesting-aware;
multiline macro bodies and typedef aliases therefore participate in donor-drift
checks rather than only their first physical line. Definitions in separate
preprocessor branches remain separate entries, and configured header templates
are rendered from the donor's `configure.ac` version contract. The schema
derives item identity from `kind`, `name`, `source`, `detail`, and
`conditions`; it does not duplicate that tuple in a serialized ID. C lexical
normalization removes comments and collapses formatting trivia while preserving
exact bytes inside string and character literals. Unterminated comments or
literals fail generation.

The ledger records what upstream declares, never where: an item carries no
donor line number, and a behavior anchor is the unique donor text it quotes.
When upstream moves, a comment or a reordering that changes no declaration
leaves the committed ledger unchanged, while a changed declaration, guard or
anchor text is a ledger diff.

An item's `conditions` record the complete active directive history, including
prior `#if` branches before `#elif` or `#else`, so changing platform or feature
availability produces a generated ledger diff even when declaration text is
unchanged. An item without `conditions` is unconditional. Malformed or
unbalanced donor condition data fails generation.

## Binary ABI baseline

The ledger describes the sources. The binary baseline at
[`compatibility/libxmlsec1-abi-linux-x86_64.json`](../compatibility/libxmlsec1-abi-linux-x86_64.json)
records what a C compatibility layer must match in an installed build of the
version the ledger describes, for one platform tuple:

- the exported symbols of `libxmlsec1` and `libxmlsec1-openssl`, each tied to
  the ledger item declaring it, including the internal exports prebuilt
  backend libraries link against; exports outside the `xmlSec` namespace are
  the surface of the build's statically embedded OpenSSL, which is the newest
  release or head at run time, so they are not recorded;
- the size, alignment and field offsets of every public struct, every
  enumerator value, the sizes of pointers, `long`, `size_t` and `time_t`, and
  the sizes of exported data objects, measured by a C program compiled with the
  build's own `xmlsec1-config --cflags`, so members that depend on configure
  options appear exactly as that build's consumers see them;
- the feature defines of the build and its crypto backend;
- the ownership of every exported function: whether a returned pointer is a
  value, static, borrowed from an argument, owned by the caller (and released
  with which function) or a container element; what each parameter pointing to
  a writable pointer hands out (constness is checked at that pointer, so
  `const xmlChar **` counts, and an array the function only reads is
  classified as input explicitly); and which arguments the function adopts.

Ownership comes from the reviewed
[`compatibility/libxmlsec1-ownership-rules.json`](../compatibility/libxmlsec1-ownership-rules.json).
A returned pointer or output parameter that no rule covers fails generation,
and so does a rule that matches nothing, a release function the build does not
export and a rule without a rationale. A few symbols are exported only because
the donor links without a visibility list: no header declares them with an
export marker, so no consumer can rely on them. The rules file lists each with
its rationale; any other export without a declaration, or a listed name that
is declared or not exported, fails generation.

The committed tuple is the CI build: Linux x86_64, OpenSSL backend, built by
`xml-sec-tools install-xmlsec1` with `XMLSEC1_MODERN_ORACLE=1`: the release
side against the newest OpenSSL release (`OPENSSL_REVISION=release`), the
master side against OpenSSL's main head (`OPENSSL_REVISION=main`), as the
two CI jobs build them. It holds both builds the way the ledger does: a record
both share once, a record of one build with its `only_in`. `abi-generate`
measures the build the installation's marker names and keeps the other
build's records from the baseline file it rewrites, so regenerating one build
never loses the other; the shared records of both must agree. The `upstream`
versions are the ones each side was measured at: a kept side keeps its
version until it is measured again, and a side not measured yet is `null`,
which `abi-check` refuses. Toolchain
versions are not part of the baseline; the generator prints the compiler it
used. The required CI job regenerates the release's side, keeps the result as
the `libxmlsec1-abi-baseline` artifact and fails on any difference; the
upstream drift job does the same for master (`libxmlsec1-abi-baseline-master`),
so a reviewed change can be committed from the artifacts.

```sh
cargo run -p xml-sec-capability-ledger -- abi-check \
  compatibility/libxmlsec1.json \
  compatibility/libxmlsec1-ownership-rules.json \
  "$XMLSEC1_PREFIX" \
  compatibility/libxmlsec1-abi-linux-x86_64.json
```

`abi-generate` takes the same arguments and writes the baseline. Both refuse an
installation of another version than the one the ledger describes; the
installer records the commit and version it built beside the build.

## The library's own ABI snapshots

The libxmlsec1-compatible library records its own ABI per platform tuple in
`compatibility/xml-sec-xmlsec1-abi-<tuple>.json`: every export of its shared
library under any name (each must be declared by its headers), its kind and,
where the format records it, the size of an exported object; the data model,
the size, alignment and field offsets of every struct of the binary baseline
and every enumerator value, measured through our headers with the tuple's
compiler; the version macros and the results of the version checks; and every
klass identity (a getter returns the same klass on every call, with its sizes
and name, or null for a klass the provider lacks). The same probe programs are
linked against the static library and must print the same.

A tuple names the operating system, architecture and compiler ABI: GCC and
Clang share `linux-x86_64-gnu`, MSVC and MinGW are `windows-x86_64-msvc` and
`windows-x86_64-gnu`. CI checks the snapshot of each tuple of its matrix
(Linux x86_64 with both compilers, Linux i686, macOS, Windows MSVC and MinGW)
and, on a difference, keeps the generated one as an artifact. An intended ABI
change is accepted by regenerating the snapshot in the same change:

```sh
cargo run -p xml-sec-tools -- capi --abi --generate
cargo run -p xml-sec-tools -- capi --abi --target i686-unknown-linux-gnu
```

Where no libxmlsec1 baseline exists for a tuple, the snapshot proves the
library's ABI stable between its releases, not equal to libxmlsec1's.

<a id="two-builds"></a>
## Two builds

<a id="not-offered-c-surface"></a>
The library offers the generic public C API of both builds, except the
functions that read or write a file, load external entities or take a libxml2
parser context (classification `not-offered-c-surface` in
[`compatibility/libxmlsec1.json`](../compatibility/libxmlsec1.json)): a note in
the headers takes the place of their declarations. Its headers are otherwise the
release's, which distributions ship and callers' programs were written
against, structures with their fields included, with the public declarations
master added. It reports master's version and follows master's behavior; the
`xmlsec1` command follows the release. Each difference between the builds is
reviewed. The rules file classifies every
item as before, and its `divergences` list must cover every item of one build:
each divergence names the build (`only_in`), the item kinds and names it
covers (and, for a string's value, the values it was reviewed for, so a new
value needs a new review), a rationale, and `followed`, whether the library
takes that build's form. Whether the library offers the item at all is its
classification: an option only master's command has is not followed and
planned, and a generic C form of a build the library does not
follow is intentionally unsupported (a rule with `"followed": false` selects
the items whose divergence the library does not follow). An item of a backend
header keeps the backend classification whatever its build: a transform klass
getter function (kind `backend-api`) whose algorithm the provider implements
is `provider-limited`, every other backend item `intentionally-unsupported`,
including the getter macros a backend header defines (some expand to null). A
public declaration of the release is followed whatever master did with it:
deprecated, removed, renamed, or moved to a private header. What master
declares only in its private headers is not followed. An item of one build
that no divergence covers fails generation, and so does a divergence that
covers nothing or shares its id with another. A release that carries
everything master has leaves no divergence: the list is empty until master
moves on.

The same split runs through the other oracle checks:

- `xmlsec1-headers` writes and checks the headers from the release's
  installation and the ledger's followed master declarations, so it takes a
  release installation only;
- `capi --xmlsec1` compares the library with each build. A scenario one build
  lacks or changed is marked in the programs' `tree.h` (`XS_MASTER_BEGIN`,
  `XS_RELEASE_BEGIN` and their pairs), and the library's lines of it are
  dropped before the comparison with the other build. The structure layouts
  are compared with the release, since master keeps its structures private. The
  donor examples are exported from `donors/xmlsec` at the commit the
  installation was built from (the checkout must have that commit; its
  working tree does not matter) and run as that commit's `make check` runs
  them; an encryption, whose output is random, is checked by the example that
  reads its result back.

## Regenerating

Generation reads both builds: a checkout of the newest release tag and one of
master's head. A check reads one, compares its side of the ledger with that
checkout and takes the other side from the committed file.

`oracle-revisions release` prints the release commit on its `xmlsec1=` line;
one checkout per build:

```sh
cargo run -q -p xml-sec-tools -- oracle-revisions release
git -C donors/xmlsec fetch origin master <release commit>
# the first time:
git -C donors/xmlsec worktree add --detach ../xmlsec-release <release commit>
# later, when the release moves:
git -C donors/xmlsec-release checkout --detach <release commit>
git -C donors/xmlsec checkout --detach origin/master

cargo run -p xml-sec-capability-ledger -- generate \
  donors/xmlsec-release donors/xmlsec \
  compatibility/libxmlsec1-rules.json \
  compatibility/libxmlsec1.json

cargo run -p xml-sec-capability-ledger -- check release donors/xmlsec-release \
  compatibility/libxmlsec1-rules.json compatibility/libxmlsec1.json
cargo run -p xml-sec-capability-ledger -- check master donors/xmlsec \
  compatibility/libxmlsec1-rules.json compatibility/libxmlsec1.json
```

The behavioral artifact takes the same arguments with `behavior-generate` and
`behavior-check`; an anchor present in one build only names it with `only_in`.

Each command prints the version and commit it read. Extraction reads a detached
snapshot of the checkout's `HEAD`, so tracked edits and build-generated files in
the donor checkout cannot affect the artifact or be overwritten by generation.
CI checks out the commit its revisions step resolved. An upstream change to the
recorded surface requires reviewing the extracted diff, covering a new
difference between the builds with a divergence, changing classification rules
where capabilities changed, and updating category-count regression tests.

## Building an oracle

`XMLSEC1_REVISION` selects what `install-xmlsec1` builds: `release` (the
default) the newest release tag, `master` master's head, a full commit id that
commit. `XMLSEC1_COMMIT` gives a release or master build the commit already
resolved for it, as each CI job passes the one its checkout and cache use. The
installer records the commit, version, OpenSSL and build beside the
installation, and the checks above read the build from there: they need a
`release` or `master` build, so a commit is checked as one with
`XMLSEC1_REVISION=release XMLSEC1_COMMIT=<commit>`; a build of a bare
commit names no build and is refused. A checkout given as
`XMLSEC1_SOURCE_DIR` must stand on the revision asked for; the installer
refuses another and names the commands that move it.

```sh
XMLSEC1_REVISION=release XMLSEC1_MODERN_ORACLE=1 XMLSEC1_PREFIX=/tmp/xmlsec1-release \
  cargo run -p xml-sec-tools -- install-xmlsec1
XMLSEC1_PREFIX=/tmp/xmlsec1-release cargo run -p xml-sec-tools -- capi --xmlsec1
```

## The OpenSSL of the oracle

The modern oracle embeds a private static OpenSSL, which `OPENSSL_REVISION`
selects: unset or `release`, the newest upstream release when the installer
runs, verified against the `.sha256` published beside its archive; `main`,
upstream master's head; a release version or a full commit id, that one. No
version is stored: the installer prints the one it built and records it beside
the build, and a cache of another OpenSSL is rebuilt. CI builds the newest
release in its required jobs and master in the advisory upstream drift job;
`cargo run -p xml-sec-tools -- oracle-revisions release` (or `main`) prints
what a run would build, together with the libxslt commit; with `libdigidocpp`
after it, that oracle's commit alone.
