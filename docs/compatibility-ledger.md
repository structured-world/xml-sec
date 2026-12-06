# libxmlsec1 compatibility ledger

The machine-readable ledger at
[`compatibility/libxmlsec1.json`](../compatibility/libxmlsec1.json)
is the compatibility baseline for libxmlsec1 at the upstream commit
[`compatibility/libxmlsec1-donor-commit.txt`](../compatibility/libxmlsec1-donor-commit.txt)
pins. It records the version upstream's `configure.ac` declares at that commit.
The required CI jobs check it against the pinned commit; the advisory
`upstream master drift` job checks it against master's head, so an upstream
change to the surface it records shows there before the pin moves (see
[moving the pin](#moving-the-pin)). It inventories the public surface:

- installed headers (including configured template values), exported functions
  and variables, the functions libxmlsec1 exports for its crypto backends from
  headers it does not install (`src/*.h`, kind `internal-export`), every
  conditional macro definition, compiler-provided build
  defines, typedef aliases, public enums, structure layouts, callbacks, class
  IDs, complete registry families, and the exact nested preprocessor branch
  path controlling every header item;
- generic and crypto-backend-specific APIs;
- algorithm and key-data URI constants and key serialization formats;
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
| `provider-limited` | The Rust provider abstraction implements the corresponding cryptographic transform, whose URI the native API claims, but not the backend-specific C symbol. From C, the generic klass identity runs digest, signature and HMAC algorithms; cipher, key-wrap and key-transport klasses are not provided yet. |
| `binary-abi-incompatible` | The item belongs to libxmlsec1's generic C source/ABI surface, for which no C tier is claimed yet; the libxmlsec1-compatible library may already declare and implement it. |
| `intentionally-unsupported` | The item is deliberately excluded, with the reason in its classification: the backend-specific headers, the functions that read a file or take a libxml2 parser context, and the internal exports of libxmlsec1's crypto libraries. |
| `planned` | The item is a visible parity target and is not implemented yet. |

A planned donor test family may reference executable corpus evidence. This
means every vector is imported, run, and assigned an exact current outcome; it
does not promote the family to behavior-compatible while any vector still
depends on a planned algorithm or transform.

The classification source is
[`compatibility/libxmlsec1-rules.json`](../compatibility/libxmlsec1-rules.json).
Rules are evaluated in order, so precise supported and policy-gated URI and
backend-transform rules precede explicit planned fallbacks. A rule that matches
nothing fails generation, as does an extracted item without a rule or evidence
reference. Declaration extraction is comment-, literal-, and nesting-aware;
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
When the pin moves, a comment or a reordering upstream that
changes no declaration leaves the committed ledger unchanged, while a changed
declaration, guard or anchor text is a ledger diff.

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
`xml-sec-tools install-xmlsec1` from the pinned commit with
`XMLSEC1_MODERN_ORACLE=1` against the newest OpenSSL release. Toolchain
versions are not part of the baseline; the generator prints the compiler it
used. CI regenerates the baseline from that build, keeps the result as the
`libxmlsec1-abi-baseline` artifact and fails on any difference, so a reviewed
change can be committed from the artifact.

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

## Regenerating

Check out the pinned commit under `donors/xmlsec`, then run:

```sh
cargo run -p xml-sec-capability-ledger -- generate \
  donors/xmlsec \
  compatibility/libxmlsec1-rules.json \
  compatibility/libxmlsec1.json
```

To verify the committed artifact without rewriting it:

```sh
cargo run -p xml-sec-capability-ledger -- check \
  donors/xmlsec \
  compatibility/libxmlsec1-rules.json \
  compatibility/libxmlsec1.json
```

Generate and check the behavioral artifact with the same donor checkout:

```sh
cargo run -p xml-sec-capability-ledger -- behavior-generate \
  donors/xmlsec \
  compatibility/libxmlsec1-behavior-rules.json \
  compatibility/libxmlsec1-behavior.json

cargo run -p xml-sec-capability-ledger -- behavior-check \
  donors/xmlsec \
  compatibility/libxmlsec1-behavior-rules.json \
  compatibility/libxmlsec1-behavior.json
```

Each command prints the version and commit it read. Extraction reads a detached
snapshot of the checkout's `HEAD`, so tracked edits and build-generated files in
the donor checkout cannot affect the artifact or be overwritten by generation.
CI runs the checks from a fresh checkout of the pinned commit. An upstream
change to the recorded surface requires reviewing the extracted diff, changing
classification rules where capabilities changed, and updating category-count
regression tests.

<a id="moving-the-pin"></a>
## Moving the pin

`XMLSEC1_REVISION` selects the oracle revision in place of the pin: `master`
builds upstream master's head, a full commit id builds that commit. It is read
by `install-xmlsec1` locally, and in CI by every oracle job from the
repository variable of that name or the `xmlsec1_revision` input of a manual
CI run. Unset, everything uses the pin. To move it:

```sh
git -C donors/xmlsec fetch origin master
git -C donors/xmlsec checkout --detach FETCH_HEAD
XMLSEC1_REVISION=master XMLSEC1_MODERN_ORACLE=1 \
  XMLSEC1_SOURCE_DIR="$PWD/donors/xmlsec" \
  cargo run -p xml-sec-tools -- install-xmlsec1
```

then run the checks above, `xmlsec1-headers --check`, `capi --xmlsec1` and the
oracle tests, adapt what upstream changed, and record the commit with the same
install command plus `--pin`, which writes it to the pin file only once its
oracle has passed the installer's checks. A local checkout must stand on the
revision asked for; the installer refuses another and names the commands that
move it.

## The OpenSSL of the oracle

The modern oracle embeds a private static OpenSSL, which `OPENSSL_REVISION`
selects: unset or `release`, the newest upstream release when the installer
runs, verified against the `.sha256` published beside its archive; `main`,
upstream master's head; a release version or a full commit id, that one. No
version is stored: the installer prints the one it built and records it beside
the build, and a cache of another OpenSSL is rebuilt. CI builds the newest
release in its required jobs and master in the advisory upstream drift job;
`cargo run -p xml-sec-tools -- oracle-revisions release` (or `main`) prints
what a run would build, together with the libxslt commit.
