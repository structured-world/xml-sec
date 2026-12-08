# Reproducible XML Security Benchmarks

XSLT phase, immutable reuse and amplification measurements have a separate
[reproducible runbook](xslt-performance.md).

The benchmark suite uses Divan 0.1.21, a development-only dependency. It never
changes the allocator in the published library or disables policy enforcement.
The default build contains no measurement hooks. `benchmark-internals` enables
unstable, hidden measurement entry points, not application APIs.

## Run

```sh
cargo bench --bench security --features benchmark-internals
cargo bench --bench security --features benchmark-alloc
cargo bench -p xml-sec-xades --bench lifecycle --features produce
cargo bench -p xml-sec-xades --bench augmentation --features produce
cargo run -p xml-sec-tools -- bench-latency target/performance/run-1 1000
# Optional native FIPS provider, never a fallback to RustCrypto:
cargo run -p xml-sec-tools -- bench-latency target/performance/fips-1 1000 aws-lc-fips
```

The runner requires macOS or Linux and `/usr/bin/time`; initial compilation resolves
the graph and records the lockfile and dependency metadata; subsequent runs within
that invocation are locked. Set `CARGO_TARGET_DIR` consistently if using another
build directory. Results belong in an ignored directory, not the source tree.
Do not reuse an output directory from an earlier revision or feature set.
The runner rejects source or lockfile changes during measurement. Dependency metadata
records the selected feature graph, not just the default features.
Native library search paths come from that build's Cargo messages, allowing direct
FIPS-binary execution without measuring Cargo startup or guessing build directories.

## Corpus And Boundaries

Every XML backend runs identical SAML-shaped, namespace-heavy, text-heavy,
attribute-heavy, four-signature, nested-Manifest, caller-owned external-reference,
and deep escaping-heavy workloads at two sizes. These are synthetic benchmarks,
not tenant captures or a claim of SAML protocol validation. Inputs and test keys
are fixed; encryption continues to use fresh secure randomness. Never replace
production RNG with deterministic randomness to improve a benchmark number.

Parse includes owned input and semantic arena construction. C14N uses a retained
signed document. Sign includes template copying and controlled mutations. Verify
has separate parse+operation and retained-document cases; both authenticate all
signatures. Encrypt/decrypt include XML processing and AES-256-GCM through the
selected provider. Rejection cases check corrupted signature evidence and malformed
XML on every backend, rather than interpreting an error as a successful operation.
RSA-SHA256 sign/verify use the
selected provider's actual key handle.
Every backend builds the semantic arena as it parses, so the parse case covers
that work and no separate projection phase exists. Graph compilation and execution are separate
synthetic fan-out measurements at 1/8/32/64 references, not substitutes for complete
operation measurements. Typed policy validation/checks are measured independently;
their cost must not be subtracted from an end-to-end result to claim an unsafe path.
The latency runner also samples these phases individually. Its graph widths are
16 and 64 (recorded in JSON), while Divan covers 1/8/32/64. Graph-input construction
and destruction are outside the measured phase.
Phase RSS still includes the common prepared corpus and is not an isolated phase heap.

Node-set measurements parse one 1K/16K-element signed shape outside the timer.
`node_set_enveloped` projects the whole document, excludes the enveloped element
and canonicalizes; `node_set_sparse` and `node_set_dense` select every Nth element
with its attribute and namespace nodes, build the selection directly in the named
explicit representation regardless of density (no conversion between the two), and
canonicalize. Comparing the two at each
stride, with allocation runs for peak memory, is how the sparse/dense threshold
is chosen.

`large_reference_verify` and `large_reference_sign` sign or verify one `#payload`
Reference over 256 KiB and 4 MiB of entity-free text (the `bulk` shape, kept out
of the general matrix). The canonical output dominates the input, so the
allocation run's peak shows whether the Reference digest retains that output;
with streamed digests the verification peak no longer grows with the payload.

`builder_sign` signs the SAML-shaped document through `SignatureBuilder` with an
escaped `Object`, scaled with the document and signed by its own Reference
(enveloping) beside `#payload`: each operation builds the
template, checks it against the signing policy and signs it in the document's
transaction, as an application does per message; the sign case above starts from
a prepared template instead. Parsing the input is outside the timer.

The `xml-sec-xades` `lifecycle` benchmark measures enveloped B-B creation,
countersigning (both new signature and parent assessed before publication), and
verification followed by the B-B assessment of the parent or the
countersignature, over the RSA-SHA256 creation fixtures. Each run uses a fresh
resource account. The `augmentation` benchmark measures the two halves of B-T
augmentation over the augmentation fixtures: the timestamp request (B-B
assessment, `SignatureTimeStamp` input, imprint and DER request) and its
completion (response check against the request and the input, staging, and the
verification and B-T assessment that gate publication); creating the signature
and the pending request is outside the timer. It also measures B-LT augmentation
of the B-T level fixture with the CRLs and OCSP response issued for its PKI: the
B-LT census, staging the missing values, and the verification and B-LT
assessment that gate publication. The two halves of B-LTA augmentation run over
the augmentation signature at B-LT: the archive request (B-LT assessment,
archive input, imprint and DER request) and its completion (B-LT assessment of
the unchanged generation, response check, staging, and the verification and
B-LTA assessment that gate publication). The same two halves with a SHA-512
`RenewedDigestsV2` run over the B-LT `Manifest` level fixture: the request
(B-B assessment, both renewed digests, then the B-LT assessment, archive input,
imprint and DER request over the generation staged with the renewal) and its
completion (the renewal inserted, B-LT assessment, response check, and the
verification and B-LTA assessment with the renewal confirmed that gate
publication). These are native measurements
only; the comparison with EU DSS follows.

## XAdES Lifecycle Against EU DSS

```sh
cargo run -p xml-sec-tools -- xades lifecycle --bench 30 --cold 5 --results target/performance/lifecycle-1
# One case of the eight, as CI's smoke run does:
cargo run -p xml-sec-tools -- xades lifecycle --bench 1 --warmups 1 --cold 1 --cases enveloped-rsa --results target/performance/lifecycle-smoke
```

The run needs Java 21 and builds the EU DSS probes against the current DSS release,
resolved and recorded at run time (`environment.dss` of the result), the release
`lifecycle_probe` and `level_probe` examples, and their `allocation-profile`
builds. It issues a PKI for the run with the oracle's OpenSSL (`OPENSSL_BIN`).
Each case is a packaging (`enveloped`, `enveloping`, `internally-detached`,
`detached`) with an RSA or ECDSA P-256 signer and CRL evidence; `--cases` selects
some by name, such as `enveloped-rsa,detached-ec`.

Per case, xml-sec first makes a chain, B-B to B-LTA, that DSS accepts at every
level. Both implementations then perform the same seven operations over the
same chain document: B-B creation, B-B validation, augmentation to B-T, B-LT and
B-LTA, archive renewal, and B-LTA validation. Before anything is timed, the
other implementation reads each result at its level. DSS must find it intact in
that baseline format, and from B-LT on `TOTAL_PASSED`. xml-sec reads DSS's
timestamp tokens under its CMS profile, as RFC 5652 BER, and must find the level
met. A validation is timed only when both implementations accept its input.
Both create B-B over the case's data laid out as DSS lays out that packaging
(the `Document` element of the data, or the detached file), and a creation is
timed only when both sign the same data: the same digest of data outside the
signature, or the same data in its `Object`, which xml-sec carries as XML and
DSS base64-encoded. xml-sec places an
enveloping or detached signature in a one-element host document, where DSS
makes it the document element. Anything else is recorded with the reading that decided and is never timed. In
particular, DSS's B-LT and B-LTA augmentation places the CRL that covers its TSA
only in `RevocationValues`, which EN 319 132-1 §6.3(x) does not accept for a
timestamp's validation data, so those two operations are compared for xml-sec
alone.

Equivalent results do not mean identical work inside the boundary. xml-sec
publishes an augmentation only after the verification and level assessment
that gate it: the existing level before a request, the new one after the
property is staged. DSS's `extendDocument` collects validation data but does not
assess the result it returns. Read augmentation and renewal timings with that
difference in mind.

| Boundary | Inside each sample |
|----------|--------------------|
| Warm | One in-process run from the serialized input to the serialized output. Keys, anchors and evidence are loaded and `--warmups` runs (100 by default, the same for both implementations) precede the samples, so that the JVM's compiler has settled. |
| Cold | A fresh process: native or JVM start, loading keys, anchors and evidence, the run and writing its output. Wall time includes the launch of the measuring `/usr/bin/time`. |
| Acquisition | Not measured. The run that qualifies a result acquires its timestamp tokens once, from the run's TSA, and records them; timed runs replay them and fail if they would acquire. |

Warm and cold measurements each have three repetitions per implementation in
alternating order. A warm repetition is one process: its raw samples with
p50/p95/p99, and its CPU and peak RSS from `/usr/bin/time`, which cover the
whole process. A cold repetition keeps every process's wall time, CPU and RSS.
Native allocations (calls, bytes and peak live bytes of one run) come from the
separate `allocation-profile` build, whose timings are not used. For DSS, each
warm repetition carries the JVM's thread allocation per sample and the GC count,
GC time and peak heap of its samples. These are JVM counters, not native
allocations, and the two are never added or compared as one total.

`lifecycle-bench.json` holds every entry with its qualification reading, the
environment (platform, CPU, `rustc` and `java` versions), the boundaries and the
probe binaries' digests. As elsewhere, the results carry no threshold and no
superiority claim; a one-sample run shows that the harnesses work.

CI runs every benchmark once with `-- --test`, assertions included, so a
broken workload fails before any measurement.

Setup imports keys, generates signatures/ciphertexts and validates verification
and decryption before measurement. Timed operations retain correctness assertions:
canonical bytes, deterministic RSA signature output, valid evidence and decrypted
plaintext. Their cost is included and disclosed rather than silently elided.

## Artifacts And Interpretation

Each latency JSON contains raw per-operation wall times, nearest-rank p50/p95/p99,
operations/s, actual input bytes/s, input/output lengths and relevant amplification.
Input throughput counts offered XML plus caller-owned external-reference bytes where
applicable; it is not a claim that every supplied byte was consumed on rejection.
Eight warmups and preparation are excluded from those samples. Small smoke runs
are correctness checks, not credible tail-latency baselines.

Each case runs in a fresh process. Its resources file records process CPU and peak
RSS using system `time` (macOS RSS bytes; Linux RSS KiB). This includes fixture setup,
warmup, live input/output and reporting, not just the timed operation. It is not
the allocation peak, and setup RSS must not be subtracted from a process high-water
mark. Preserve raw reports and environment metadata when comparing revisions.

Divan allocation runs wrap the system allocator and therefore perturb timing.
Only uninstrumented runs establish timing baselines. Counts cover Rust allocator
calls on the measured thread, not AWS-LC native allocations; process RSS covers
native memory too. See [Divan allocator limitations](https://docs.rs/divan/0.1.21/divan/struct.AllocProfiler.html).
Provider availability is not FIPS approval; use the supported native module environment.

Run at least three isolated repetitions on the same machine, toolchain, features,
power mode and workload; preserve all observations. This suite provides evidence,
not fixed performance thresholds or an unsupported superiority claim. Establish
stable host-specific baselines before enabling regression gates. For hot-path
investigation use `cargo flamegraph --bench security --features benchmark-internals`
with a selected Divan filter; allocation profiling remains a separate run.

The oracle CLI's `--repeat` CPU time excludes parsing and result writing. Do not
compare it directly with this suite's end-to-end wall time. Comparative native/C/ABI
measurements require separately matched boundaries and build configurations.

## Comparative Dashboard

```sh
# Competitors are built outside the product dependency graph.
cargo run -p xml-sec-tools -- bench-compare target/performance/comparison 30
# Linux: separately profile malloc-family allocations and peak heap, including C.
cargo run -p xml-sec-tools -- bench-compare target/performance/comparison-heap 30 --heap
cargo run -p xml-sec-tools -- bench-dashboard target/performance/comparison target/performance/site
cargo nextest run -p xml-sec-tools bench
```

The comparison has two levels, reported in separate dashboard sections and never
ranked against each other: command-line processes, where launch and key loading
dominate small documents, and library operations, which isolate the cost of one
operation inside a process.

### Command-line process

The runner builds Bergshamra's current source (RustCrypto only) and the
libxmlsec1 oracle from upstream's newest release (or the revision
`XMLSEC1_REVISION` names, from the `XMLSEC1_SOURCE_DIR` checkout when that
variable is set),
independently of the product dependency graph; the evidence records the
commit each was built from.
It compares both xml-sec XML backends against those CLIs: single-reference
RSA-2048/SHA-256 sign/verify and AES-256-GCM encrypt/decrypt of identical plaintext
octets, at three sizes for five deterministic document shapes. AES keys use the
same named XML key store; RSA keys use named PEM imports. These payload cases
are byte-oriented encryption, not element selection.

Every case runs at 16, 256 and 16384 repeated units. The largest size is a
production-sized document (the 16384-attribute SAML response is about 1.7 MB):
there the cost of each byte outweighs process launch and key loading, which
dominate the two small sizes.

Four workloads cover the main application uses:

| Workload | Operations | Configuration |
|----------|------------|---------------|
| SAML assertion | sign, verify | Enveloped exclusive-C14N signature over an `Assertion` inside a `Response`. The signer writes its certificate into `X509Data`; verification trusts only a root CA, receives an untrusted intermediate CA, and must also reject a wrapped forgery that repeats the signed ID. Bergshamra verifies with `--enabled-key-data x509 --strict`. |
| Element | encrypt, decrypt | A standalone `Payment` element as `Element` `EncryptedData`: AES-256-GCM content key transported with RSA-OAEP to the recipient certificate, decrypted with its private key. |
| Element in place | encrypt, decrypt | The same `Payment` encrypted where it stands inside an `Order` (`--node-id`); decryption restores the whole document. |
| XSLT reference | sign, verify | A same-document reference transformed by an XSLT 1.0 stylesheet before exclusive C14N. |

What Bergshamra supports is established by each run, not assumed: every
operation of every workload is attempted, and a Bergshamra result that fails
the cross-checks below is recorded as unsupported with the observed reason and
never timed, while a failure of xml-sec or libxmlsec1 stops the run. Its
library API encrypts a template-supplied payload only, so in-place encryption
is reported as unsupported there, and its signing, encryption and decryption
accept serialized XML only, so they are unsupported at the prepared-document
boundary; its verification runs at both boundaries. Each boundary is excluded
on its own, so a result from the boundary an engine does support is still
cross-checked before it is timed.

Before timing, each engine's signature is verified by every engine, each
ciphertext is decrypted by every engine, and all engines must reject a modified
signed value. Payload plaintexts must match exactly; XML documents may differ
only in the XML declaration and surrounding whitespace the writing engine emits.
A crash or timeout is failure, not successful rejection.

Every sample includes fresh process launch, key loading, file I/O and operation;
three interleaved repetitions rotate engine order. File caches are warm. CPU
and RSS use system `time`; wall time also includes the common measurement wrapper
and parent launch overhead. No CLI result is compared with retained-DOM or other
library-only measurements. Sign/encrypt outputs are written to files equally.
Input throughput and output amplification are derived from those actual files.
System `time` CPU counters have coarse resolution; very short operations can
legitimately report zero CPU seconds. They are not high-resolution phase profiles.
Before building, the runner aligns the untracked library lockfile to the
measured Bergshamra commit; measurement freezes and archives both Rust
dependency graphs and source fingerprints.

Optional Linux Valgrind runs record total malloc-family allocation calls/bytes
with Memcheck and sampled peak live heap plus allocator overhead with Massif.
These cover Rust and native allocations on the same boundary, include startup
and teardown, and exclude stacks and non-malloc memory mappings. Massif peaks
are sampled, not an exact allocation high-water oracle. Their times are never
used as latency samples; they are not directly comparable to Divan counters.
The raw logs, commands, source/binary identities, lockfiles and feature graphs
are retained in CI artifacts. Missing metrics are displayed as not measured.

### Library operation

The same corpus and keys drive one in-process harness per engine:

- xml-sec through its Rust API (`SignContext`, `VerifyContext`,
  `EncryptedDataBuilder`, `DecryptContext`, xmloxide backend, RustCrypto);
- Bergshamra through its Rust API, linked only from `benchmarks/competitors`, a
  project outside the xml-sec workspace. Every run measures Bergshamra's current
  code: it takes the commit its default branch points at, builds the command
  line from that commit, moves the library harness to the same commit, and
  records the commit in the evidence;
- libxmlsec1 through its C API (`benchmarks/libxmlsec1-library.c`), linked
  against the same oracle build as the command-line comparison (upstream's newest
  release, or the revision `XMLSEC1_REVISION` selects) and the OpenSSL inside it; the
  evidence records the commit the installation was built from.

Each process loads keys, trust anchors and settings once, validates its first
result, runs three warmups and then times every sample around the operation
alone. Two boundaries are measured:

| Boundary | Inside each sample |
|----------|--------------------|
| Parse and operation | Parsing the serialized input, the operation and serializing its result. |
| Prepared document | The operation on an already parsed document, without serialization. A mutating operation receives a fresh parsed copy outside the timer. libxml2 registers declared IDs while preparing the document. |

Each engine is configured for the same workload, as its own command line would be:

| Engine | Configuration beyond defaults |
|--------|-------------------------------|
| xml-sec | Chain validation of `X509Data` to the trusted root (`key_trust.verify_x509_chains`); libxmlsec1 XSLT stylesheet semantics; encryption and decryption policies permitting exactly AES-256-GCM with RSA-OAEP MGF1-SHA1, the one key transport all engines share. |
| Bergshamra | `DsigContext::new_permissive` with `enabled_key_data_x509` and `strict_verification`, trusted root and untrusted intermediate, as `verify --trusted --untrusted --enabled-key-data x509 --strict`. |
| libxmlsec1 | The keys and trust of the command-line comparison, a 256-bit AES session key, and declared IDs registered with duplicates refused. |

Before timing, every result each engine produces at either boundary is consumed
by every other engine: signatures verified, ciphertexts decrypted to the
original document. Every verifier must reject the changed signed value and the
wrapped SAML forgery. A harness answers an operation its engine lacks with the
reason (exit status 3); the runner records it as unsupported and never times it.
Bergshamra cannot encrypt in place, and its signing, encryption and decryption
accept only serialized XML; whatever else it fails the cross-checks on is
recorded as unsupported with the observed reason.

Every process is wrapped by system `time` for RSS, which covers the whole
process including key loading and warmups. Allocation counts come from separate
instrumented builds whose timings are never reported: the Rust harnesses'
`allocation-profile` feature installs a counting global allocator, and on glibc
the C harness replaces the malloc family. Both count every heap allocation in the
process during one operation: calls, requested bytes and the peak of live bytes
above the operation's start. Live bytes are the allocator's usable block sizes
for every engine, so the peak includes allocator rounding the same way.
Elsewhere the C allocation profile is reported as not measured.

### Regression report

```sh
cargo run -p xml-sec-tools -- bench-regression BASELINE_DIR CANDIDATE_DIR OUTPUT_DIR
cargo nextest run -p xml-sec-tools bench::regression
```

The report compares two comparison runs, each a directory with `comparison.json`,
`library.json` and `build.json`. The comparison runner writes the latter
(`cargo run -p xml-sec-tools -- bench-identity NAME=VALUE...` prints it alone):
compiler versions, the features of every binary, native flags, the heap-profiling
mode and the competitor commit the run measured, every environment override of the build
(`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_PROFILE_*`, `CARGO_BUILD_*`, `CC`,
`RUSTC_WRAPPER`, `CFLAGS` and similar) and digests of the Cargo configuration
files that apply, in Cargo's precedence order with each file's place. A
run whose identity cannot be recorded fails. The report writes
`regression.json` with every case of either run and a short `regression.md`.

Runs are compared only when both have more than one sample and at least three
repetitions, and they match in platform, architecture, CPU model, sample and
repetition counts, build identity and corpus digests. Otherwise every case is
reported as incomparable with the reasons; a one-sample run proves that the
harness works, not how fast anything is. A case one run lacks, an unsupported
operation and a missing allocation profile are stated as such, never as zero.
A supported case without the run's number of repetitions, or with a missing or
non-positive percentile, makes a baseline unusable and fails the candidate.

For comparable cases the report keeps each repetition's p50/p95/p99 and peak RSS
from both runs, their medians and ratio, the change in allocation counts, and
whether the candidate's repetitions lie above, below or within the baseline's.
It applies no threshold and gives no pass or fail verdict: thresholds need
repeated comparable baselines on a controlled host, which shared runners are not.

CI fetches the last published default-branch run from Pages as the baseline,
writes the report into the comparison artifact and the job summary, and the
dashboard publishes it with the run. When the published site has no usable run,
the report says that no baseline exists. Comparison, benchmark-smoke and fuzz
artifacts are kept for one day, for inspecting a recent run; no later run reads
them. The observatory deletes its site artifact once Pages has deployed it.

CI uses the shared comparison workflow to build dashboard artifacts on PRs;
Benchmark Observatory publishes only validated default-branch results to GitHub Pages. One-sample PR
runs prove correctness, not performance. Shared runners and 30-sample runs do
not establish reliable p99 thresholds. The dashboard deliberately makes no
speed superiority claim. Standalone parse/C14N, multiple signatures, Manifests
and external resources are not ranked without matching processor boundaries.

References: [Bergshamra CLI](https://github.com/kushaldas/bergshamra/blob/main/crates/bergshamra/src/main.rs),
[Valgrind Massif](https://valgrind.org/docs/manual/ms-manual.html),
[Replacing malloc in glibc](https://www.gnu.org/software/libc/manual/html_node/Replacing-malloc.html),
[GitHub Pages workflow](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages).

`benchmarks/Dockerfile` supplies the Linux profiling tools. Use a writable source
checkout, since the runner updates `benchmarks/competitors/Cargo.lock`, and a
separate writable output/build directory selected through `CARGO_TARGET_DIR` and
`XMLSEC1_PREFIX`. A pre-staged competitor checkout (`BERGSHAMRA_SOURCE_DIR`) must
be clean and at the competitor's current remote `HEAD`. Container results
describe that container's architecture, not the host.
Both Rust binaries are built with the same stable compiler, recorded in `build.json`,
and linked by mold through the image's per-target `CARGO_TARGET_*_RUSTFLAGS`; a
`RUSTFLAGS` passed into the container replaces them.
Keep build artifacts on a Linux-native volume when running Docker on macOS; only
source and exported reports need bind mounts.
