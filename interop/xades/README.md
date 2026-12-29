# XAdES interoperability corpus

Transform/C14N and XMLDSig interoperability is **verified** for the cases below.
This is not a claim of complete XAdES or trusted-signature compatibility.
All validation runs are local; fixtures are never uploaded to online validators.

## Implementation under test and API

- The corpus checks the commit it runs on; CI runs it on every commit. Each live run
  records that commit, its tool versions and the resolved dependency versions and
  features in the output directory, outside Git.
- Probe: `cargo build -p xml-sec-xades --example interop_probe`, default XAdES features.
  Core features: `std,xmldsig,c14n,xml-backend-xmloxide,embedded`.
  This probe does not enable XMLEnc, XSLT, FIPS, PKCS#11 or legacy crypto.
- Independent oracle: the **newest native libxmlsec1 release (openssl)**, built from its
  source by `install-xmlsec1`, which also builds the OpenSSL it links. This is not this
  repository's Rust `tools/xmlsec1`. The corpus refuses an oracle older than 1.3.14.
- Independent profile diagnostics: the **current EU DSS release**, built with the current
  Maven 3 release and OpenJDK 21. Each run resolves both from Maven Central's version lists
  (pre-releases excluded, Maven limited to its major version 3) and records them, with the
  slf4j binding and the dependency plugin it calls, in `versions.json` of its DSS build
  directory; nothing in the repository fixes them. When a transfer from Maven Central fails,
  as it does for a rate-limited CI address, the rest of the run downloads from Google's
  mirror of it, and the logs of those downloads end in `-mirror`; an artifact Central lacks
  or a fault of the machine itself, such as a full disk, fails the run. Maven gets either
  address as the project's own `central` repository, so the Maven settings of the user and
  the installation stay in force. Maven does not send the credentials those settings hold for
  `central` to the mirror, unless they name its address: it binds them to Central's own.
  Google's mirror is trusted as Maven Central is, by decision: either may supply Maven, its
  plugins and the DSS JARs, all of them code the run executes. So what an earlier run left in
  `.tools/xades-dss` is reused whichever of the two served it, also once Central answers
  again. The SHA-512 checked when Maven is unpacked detects a damaged download; it is not
  evidence of the origin. To run on Central alone, block the mirror's host and delete
  `.tools/xades-dss` first.
  Expectations are in `dss-evidence/expectations.json` and
  `dss-investigation/*expectations.json`; CI compares fresh observations with them.
  Dependency trees, actual outputs and full reports are run artifacts, excluded from Git and the bundle.
  CI uses the newest libxmlsec1 release built by the repository's installer, stable Rust and JDK 21.

The Rust probe uses `with_verified_request`, original `SignatureEvidence`,
`select_signature`, `visit_authenticated_references`, and
`replay_reference(ReferenceOutput)`. `validate_basic` receives that same verified session.
It records `accepted(document)` separately from `all_valid()`. It never reconstructs a
verification context to bypass failed authentication or requests replay on an unauthenticated
instruction. `store_pre_digest(true)` captures the original attempt's diagnostic octets and
SignedInfo; authenticated replay bytes are compared separately. The signature over SignedInfo is
verified before any Reference; when it fails, no Reference runs and those artifacts are **not run
or blocked**. After a verified signature every Reference produces its own result, and XAdES
refuses a signature whose core status is invalid. A failed digest does not make replay an
authenticated evidence channel.

## Inputs and byte evidence

`cases.json` enumerates **34** synthetic signed documents and mutations. The base
XAdES envelope has two references: business data and typed `#sp` SignedProperties.
Every positive base input is signed by independent libxmlsec1 with RSA-SHA256/SHA-256.
None of these base inputs is signed or verified by Rust alone. The only signatures Rust
creates or augments are those of the B-B creation and B-T, B-LT and B-LTA augmentation
rows below, and EU DSS assesses them independently.

| Scenario / boundary | Status | Observation |
| --- | --- | --- |
| Exact reproducer's `/descendant::ds:Signature` Filter2 subtract | verified | Reference octets, digests, SignedInfo and XMLDSig agree |
| Ordinary enveloped-signature control | verified | Both references and signature agree |
| Filter2 intersect → subtract → union; subsequent union restores a removed subtree | verified | Order and restored content reflected in exact octets; mutation of union-selected content fails |
| Attribute / namespace-axis selection | verified | Both engines emit the same subset bytes; original-owner coverage is not inferred |
| C14N 1.1 as Reference transform | verified | Omitted ancestors contribute normalized `xml:base` and `xml:lang`; their `xml:id` is not inherited |
| C14N 1.1 as SignedInfo CanonicalizationMethod | verified | Independent SignedInfo bytes include inherited base/lang, not the ancestor ID |
| Comments | verified | Explicit `#xpointer(/)` plus WithComments retains comments; changing them fails. Ordinary empty URI omits comments and their mutation survives |
| Namespace, namespaced attribute, xml:id and xml:base mutations | verified | Each covered mutation fails reference digest comparison |
| Included content / SignatureValue / KeyInfo signer certificate mutation | verified | Digest, signature mismatch or key validation refuses as appropriate |
| Excluded subtree / appended unsigned Signature Object mutation | verified | Original signature remains valid; reference bytes are unchanged |
| Empty transform result | verified | SHA-256(empty) verifies; expected business-object acceptance is false |
| Duplicate ID | verified | Rust refuses ambiguous `#payload` resolution; oracle also refuses with equivalent ID registrations |
| Wrapping / wrong expected object | verified | Original signed Data remains valid under Wrapper; replacement Data is rejected as expected target |
| Unknown algorithm / malformed XPath | verified | Explicit parse/transform errors; no permissive retry |
| External HTTPS / file URI | verified | Explicit URI-policy refusal before resource resolution; no caller external bytes or implicit I/O |
| `here()` with explicit libxmlsec legacy mode | verified | Independent signature verifies, bytes agree |
| Same legacy `here()` input in specification mode | failed | Intentional semantic difference: first Reference differs at byte 0, expected length 344 vs actual 0; no hidden mode switch |
| XAdES Target, missing/wrong SignedProperties Type, certificate digest substitution, Rust | verified | XMLDSig stays valid; `validate_basic` refuses binding or returns unbound certificate / unmet B-B requirements |
| DSS semantic Target binding | failed | Required XAdES binding is not checked in the tested path, even with StructuralValidation=FAIL; FC alone only covers base format |
| DSS signing-certificate digest check in ISC | failed | A matching root digest is counted despite no reference to the selected signer; see the focused investigation |
| DSS missing Type classification | verified | DSS reports XAdES-BES rather than Baseline-B; Rust refuses SignedProperties binding |
| Full XAdES/trust verdict from DSS | failed | All nine global outcomes are INDETERMINATE / CERTIFICATE_CHAIN_GENERAL_FAILURE; no revocation data was supplied |
| B-T/B-LT/B-LTA over a test PKI (`crates/xml-sec-xades/tests/fixtures/levels`) | verified | OpenSSL issues every token, CRL and OCSP response; `xades levels` compares DSS's format and indication on each fixture, `validate` reaches the same levels, detached, parallel and countersigned structures included |
| RFC 3161 token without stated accuracy | verified | Rejected unless `Inputs::accuracies` states the accuracy of its authority and signed policy (RFC 3161 §2.4.2); a token's own field comes first |
| Signatures produced by DSS | verified | `xades levels` reads them at the tag of the run's DSS release, outside the repository: `xades-lta-valid` meets B-T and copied tokens are rejected. Its last archive TSA has no status in the document, so B-LT and B-LTA stop at `NoSource` (EN 319 132-1 §6.3(x)). `xades-t-with-tsvd` carries an unsorted certificate SET OF: `TimestampTokenEncoding::Declared` refuses it because an unmarked token is DER (§5.1.3), `TimestampTokenEncoding::Ber` reads it as RFC 5652 BER |
| OCSP responder outside the issuer | verified | Counts only as `Inputs::responders` configures it for that issuer (RFC 6960 §4.2.2.2) |
| `RenewedDigestsV2` over a signed Manifest | verified | B-LTA with SHA-512 renewal of a SHA-256 Manifest reference; a wrong new digest or reference digest stops the level with `Outcome::Renewal` (EN 319 132-1 §5.5.3). No independent validator checked it |
| Caller-supplied CRLs and OCSP responses | verified | They answer status but do not count as incorporated, so the level stays unmet |
| B-B signatures created by `xml-sec-xades` (`produce`) | verified | `xades creation` signs enveloped, enveloping, internally detached, detached, parallel, countersigned and nested countersigned documents, a detached signature over two files, an enveloped one with inclusive canonicalization, references the caller composes (XPath, XPath Filter 2.0, XPointer with comments, XSLT, detached XML, an element by Id), a named base64 object, chosen and default namespace prefixes, placements before, after and inside an element, a signed `KeyInfo` and a signed `Manifest` over two detached files through the public API (`crates/xml-sec-xades/tests/fixtures/creation`); DSS classifies every signature, each countersignature included, as XAdES-BASELINE-B with an intact value and intact references, and passes ISC and CV. The overall indication stays INDETERMINATE: no revocation data is supplied |
| Optional qualifying properties created by `xml-sec-xades` (`produce`) | verified | `xades creation` signs, through `properties_probe` and the public API, an explicit signature policy digested over its document as given and after Canonical XML, each with its `SignaturePolicyStore`, an implied policy, a store naming a local copy and one added to the first of two signatures after signing, a policy whose digest the signer supplies without the document with every kind of qualifier, an ETSI TR 102 272 ASN.1 policy digested as that specification defines (`SPDocDigestAsInSpecification`) and stored after signing, commitments over every object and over one reference with a qualifier, claimed roles and a signed assertion, a full production place, format details of a base64 object and a countersignature with a place and a role; and, through `augment_probe` over the content fixtures (`crates/xml-sec-xades/tests/fixtures/content`), an `AllDataObjectsTimeStamp` and an `IndividualDataObjectsTimeStamp` over two references in reverse order, and one token in two properties, each token from an OpenSSL TSA for the request `request_content_timestamps` encodes before the signature exists. DSS reads every property back: it identifies each stored policy with a matching digest (the ASN.1 one only when the document carries the optional `signPolicyHash`), reads the supplied policy's qualifiers, the commitments, roles, place and timestamp types, finds every token intact over its message imprint and classifies each signature as XAdES-BASELINE-B |
| B-B signature forms created by DSS | verified | `xades creation` has DSS (`FormProbe.java`) make the forms its signature tests make: two parallel enveloped signatures, a countersignature and a nested one, a detached signature over two files, inclusive canonicalization and its indented serialization; `level_probe` finds every signature valid at XAdES-BASELINE-B |
| B-T augmentation by `xml-sec-xades` (`produce`) | verified | `xades creation` adds an OpenSSL TSA token, issued for the request `request_timestamp` encodes (`crates/xml-sec-xades/tests/fixtures/augmentation`), to a created B-B signature through `complete_timestamp`; DSS classifies it as XAdES-BASELINE-T with an intact token signature and message imprint. Responses for other data, without the requested nonce, under another policy or rejected are refused without changing the document |
| B-LT augmentation by `xml-sec-xades` (`produce`) | verified | `xades creation` adds, through `add_validation_data`, the OpenSSL CRLs and delegated OCSP response of the level fixtures (`crates/xml-sec-xades/tests/fixtures/levels`) to their xmlsec1 B-T signature as one `AnyValidationData`; DSS classifies it as XAdES-BASELINE-LT with TOTAL_PASSED. The values include the CA certificates the TSA shares with the signer, which EN 319 132-1 §6.3(x) does not accept from `KeyInfo` for a timestamp. Over the content fixtures, `refresh_validation_data` adds a newer generation of both CAs' CRLs to a signature that already meets B-LT with the first; DSS reads all four CRLs and still classifies it as XAdES-BASELINE-LT |
| B-LTA augmentation and archive renewal by `xml-sec-xades` (`produce`) | verified | `xades creation` continues the created B-T signature through the public API: the CRLs of both CAs (`crates/xml-sec-xades/tests/fixtures/augmentation`), an `ArchiveTimeStamp` from an OpenSSL token issued for the request `request_archive_timestamp` encodes, then a second archive over the first. DSS classifies both documents as XAdES-BASELINE-LTA with TOTAL_PASSED and finds every token intact over its message imprint |
| `RenewedDigestsV2` created by `xml-sec-xades` (`produce`) | verified | `request_archive_timestamp_with_renewal` renews the SHA-256 detached object of the level fixtures' B-LT `Manifest` signature (`b-lt-manifest.xml`) under SHA-512, and `complete_timestamp` adds the renewal with an archive from an OpenSSL token issued for the request it encodes. The renewed digests equal the ones the fixture generator computes with OpenSSL over xmllint canonicalization, and `xades creation` has DSS classify the result as XAdES-BASELINE-LTA with TOTAL_PASSED, both tokens intact over their message imprints. DSS does not process `RenewedDigestsV2` itself |
| Lifecycle in both directions with DSS (`xades lifecycle`) | verified | Over a PKI issued for the run, one implementation creates a B-B signature, the other takes it to B-T, B-LT and B-LTA, and the first renews the archive; the implementation that did not make a step validates it, and every document keeps the B-B `SignedInfo` and `SignatureValue` byte for byte and every earlier unsigned property in its exclusive canonical form. Enveloped, enveloping, internally detached and detached packaging, RSA-SHA256 and ECDSA P-256 signers, and CRL, OCSP and revoked-signer evidence; each further algorithm DSS's signature tests use (RSA-SHA512, RSASSA-PSS, ECDSA on P-384 and P-521, ECDSA with SHA3-512, Ed25519, Ed448, DSA-SHA256) over an enveloping signature; and each signature form DSS's tests make (parallel signatures, a countersignature and a nested one, a detached signature over two files, inclusive canonicalization, DSS's indented serialization, which xml-sec augments, and a signature whose reference signs its `KeyInfo`), every top-level signature augmented and every signature's parts and earlier properties preserved at each step; 63 lifecycles. Structure, cryptographic status, evidence and trust are separate fields of `lifecycle/expectations.json`, whose `notes` explain each recurring outcome. With CRL or OCSP evidence, DSS reaches TOTAL_PASSED on every B-LT and B-LTA xml-sec makes from a DSS signature, except Ed25519 and Ed448, where its default policy reads INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE at both levels although it finds the signature value intact, and augments every xml-sec signature to B-LTA; with a revoked signer it reads xml-sec's B-LT and B-LTA as INDETERMINATE/REVOKED_NO_POE. xml-sec refuses DSS's tokens as DER (EN 319 132-1 §5.1.3: their certificate SET OF is unsorted); read as BER, they meet B-T, while the B-LT and B-LTA DSS makes stay unmet because DSS places the CRL covering its TSA only in `RevocationValues` (§6.3(x) requires a time-stamp's validation data in `TimeStampValidationData`, `AnyValidationData` or the token), so xml-sec does not renew such an archive. Every archive DSS renews over an xml-sec B-LTA is met. A revoked signer stops DSS at B-LT and at renewal |
| DSS signature and extension tests (`xades dss-catalogue`) | verified | `dss-catalogue.json` classifies every signature and extension test class of `dss-xades` at the tag of the current DSS release: covered by named `lifecycle/`, `creation/` or `dss-form/` cases, unsupported for named capabilities (TS 101 903 levels and formats, evidence records), or not applicable for a named reason (DSS API behaviour, PKI scenarios of its validation policy, its input handling and serialization, forms EN 319 132-1 forbids, how its configured policy validator judges a supplied digest). A test class is a file of the `signature` and `extension` test directories whose name ends in `Test.java` and does not start with `Abstract`, as DSS names its concrete tests. The check fails on a class the release adds or drops and on a name the catalogue does not define |
| ASiC-S and ASiC-E containers in both directions with libdigidocpp (`xades asic`) | verified | `asic_probe` signs the files of a container it reads with `structured-asic` and passes to xml-sec one by one, and `digidoc-tool` opens the result: names with spaces and with a literal `%20` select the same file in both, and a changed file and a forged `SignatureValue` fail in both for the same reason. A container `digidoc-tool` signs verifies here at XAdES-BASELINE-B over the same files. libdigidocpp reports every B-B signature as invalid because it requires a timestamp; the comparison reads its other diagnostics. Recorded differences: libdigidocpp finds no file for `/contract.txt`, which RFC 3986 §5.2.2 resolves to the container root; its release 4.5.2 digests a file whose CRC does not match, which `structured-asic` refuses to read, while its master refuses the whole container; and it refuses a container with an unsigned file, which xml-sec leaves to the application, since the verification lists the References it covered. libdigidocpp 4.5.2 cannot read any file Reference with libxmlsec1 1.3.13 and later, which allow only same-document URIs by default; it does with 1.3.9 |
| EU Trusted Lists, legal qualification | not run or blocked | Outside this corpus; no such trust service inputs |

Only the 100 independent libxmlsec1 `expected-reference-N.bin` and
`expected-signedinfo.bin` vectors are retained in `results/` and `dss-investigation/`.
Every vector is consumed by the mandatory live check. Rust Reference/SignedInfo outputs,
authenticated replay bytes, versions and verification summaries are regenerated outside
the corpus. For each available pair the run records lengths, SHA-256 hashes, decoded DigestValue,
computed digests, first differing byte (zero-based), and 24 preceding / 25 following
bytes in hexadecimal. Absence is never counted as a byte match. All positive valid
cases require two reference dumps, SignedInfo, matching DigestValues and completed replay.
The documented `here()` difference is retained, not normalized away.
Each run's summary reports the matching Reference-octet and SignedInfo pairs across
the two explicit modes. These include negative cases that remain processable;
they are not counts of fully valid signatures. Authentication failures retain their typed
causes, and References behind an unverified signature remain unexecuted.

libxmlsec1 needs `--verbose --store-references --store-signatures` to print the
buffers. They are **hex dumps**, not serialized XML. `debug_buffer` decodes them without
stripping canonical whitespace. A null empty buffer has no marker; the harness accepts
that representation only with successful reference processing and a signed
SHA-256(empty) DigestValue. It never shifts the second reference into the first slot.
Harness regression tests guard these evidence and output-directory boundaries.

## Reproduce

Run from the repository root:

```sh
XMLSEC1_BIN=/path/to/native/xmlsec1 cargo run -p xml-sec-tools -- xades check --output /tmp/xades-live-check
```

This is the same entry point used by the required `XAdES interoperability corpus` CI job.
It runs harness regressions, every retained signed fixture, both explicit here modes,
authenticated replay, all independent octet vectors, default/strict DSS expectations,
DSS's verdict on the baseline-level fixtures, DSS's validation of the signatures
`xml-sec-xades` creates and augments, and the lifecycle in both directions.
No part may skip on a missing oracle. The existing aggregate `test` job requires its success.
CI publishes actual octets, hashes, first-difference diagnostics and full DSS reports as
`xades-interop-results` run artifacts. It never updates fixtures or expectations.

The runners require POSIX process groups (Linux/macOS). Every command runs in its own
process group with a 900-second deadline; a timeout stops that group, and a descendant
that left it cannot hold the run past the deadline. Arguments are recorded before launch
and streams are logged as commands run, so a cancelled phase keeps its diagnostics.

Individual investigation commands:

```sh
XMLSEC1_BIN="$PWD/.tools/xmlsec1/bin/xmlsec1" cargo run -p xml-sec-tools -- xades corpus --results /tmp/xml-sec-xades-recheck
cargo nextest run -p xml-sec-tools xades
cargo run -p xml-sec-tools -- xades dss --results target/xades-dss-recheck
cargo run -p xml-sec-tools -- xades dss --results target/xades-dss-recheck --summarize
cargo run -p xml-sec-tools -- xades creation --results target/xades-creation-recheck
cargo run -p xml-sec-tools -- xades lifecycle --results target/xades-lifecycle-recheck
cargo run -p xml-sec-tools -- xades dss-catalogue --results target/xades-dss-catalogue-recheck
LIBDIGIDOCPP_SOURCE_DIR=/path/to/libdigidocpp cargo run -p xml-sec-tools -- xades asic --results target/xades-asic-recheck
cargo run -p xml-sec-tools -- xades asic-verify target/xades-asic-recheck/containers/digidoc.asice --results target/xades-asic-verify-recheck
```

`xades asic` builds `digidoc-tool` with CMake and the libxmlsec1 that pkg-config finds.
CMake must find the libxml2 that libxmlsec1 was linked with: with Homebrew's libxmlsec1 set
`CMAKE_PREFIX_PATH` to Homebrew's libxml2, or `digidoc-tool` loads two of them and crashes.
`digidoc-tool` opens copies of the exact bytes xml-sec judged before that build started;
`summary.json` records the SHA-256 of each container with both reports. A container without a
usable `digidoc-tool` report fails the run after the others and the signing were done.
`xades asic-verify` is xml-sec's verdict on the container `digidoc-tool` signed, which must
cover the given files byte for byte. CI runs it on a machine where no libdigidocpp code ran
and which receives only that container. Both run in required jobs with the newest
libdigidocpp release, and in advisory ones with its master.

`xades lifecycle --record` writes the observed outcomes to `lifecycle/expectations.json`
for review instead of comparing them; the reviewed `notes` stay.

`xades lifecycle --bench SAMPLES [--warmups COUNT] [--cold SAMPLES] [--cases PACKAGING-ALGORITHM,...]`
times the operations both implementations perform equivalently over the same
input (`LifecycleBench.java` on the DSS side), after the other implementation
has accepted each result. The [benchmark runbook](https://github.com/structured-world/xml-sec/blob/main/docs/benchmarks.md#xades-lifecycle-against-eu-dss)
documents its boundaries and metrics; the link is absolute because the corpus
archive carries this README without the repository's `docs/`.

Set XMLSEC1_BIN to a native libxmlsec1 with OpenSSL, version 1.3.14 or later; the
byte-dump parser reads the debug output of those versions. Upstream refuses to digest empty data unless asked,
so the run passes `--allow-empty-input`: an empty node set has a defined digest in
XMLDSig. The XML verification run uses only empty/same-document
Reference, RetrievalMethod and KeyInfoReference URI classes, plus explicit Id registrations
for Signature, SignedProperties, Data and Outside. Equivalent declarations matter for the
duplicate-ID probe. There is no `--insecure`, `--xxe`, network retrieval or file fallback.
The only network activity in the DSS runner is downloading public Maven build dependencies;
the validation step reads local documents, local test root, and no AIA/OCSP/CRL sources.
The deliberate external-URI probes are not fed to DSS.

Normal verification preserves the supplied signatures and never overwrites an existing
results directory; this also applies to the DSS runner's `--results` directory.
`--summarize` explicitly reanalyzes existing DSS reports without rerunning the engine.
`--generate` explicitly rebuilds synthetic variants, reusing retained
test credentials when present. Starting with no `fixtures/` uses the existing
`xades fixtures` generator to create a new random test chain and B-B variants.
Random new credentials change the signed bytes and hashes: archive the new set as a new
corpus, rather than comparing its signatures with this one.

The distributable archive contains this directory, license notices and a `COMMIT` file
naming the commit it was built from; the packager requires every archived file to be
committed unchanged in that commit, so a checkout of that commit holds the same corpus and the code that
checks it. Verify corpus assets with `shasum -a 256 -c interop/xades/SHA256SUMS`.
The archive also contains a root `SHA256SUMS` covering every archived file.
Build it with `cargo run -p xml-sec-tools -- xades package /tmp/xades-interop-new.tar.gz`;
the packager allows only declared inputs, independent vectors, expected DSS conclusions,
provenance and docs. Actual outputs, builds, logs and unselected generator outputs
are excluded. Update an intentionally changed corpus inventory explicitly with
`cargo run -p xml-sec-tools -- xades package --refresh-inventory`; ordinary checks and
packaging never rewrite it.

The runners encode per-case oracle and probe commands. New runs also capture commands
and stdout/stderr locally for diagnosis; Git and the distributable bundle exclude these
captures. Verification commands:

```sh
cargo nextest run -p xml-sec -p xml-sec-xades --no-fail-fast --status-level fail --final-status-level fail
cargo clippy -p xml-sec-xades --example interop_probe -- -D warnings
cargo fmt -p xml-sec-xades --check
cargo check -p xml-sec-xml-input --no-default-features
rustup target add thumbv7em-none-eabihf
cargo check -p xml-sec-xml-input --no-default-features --target thumbv7em-none-eabihf
cargo clean
```

The XAdES adapter builds without std; CI lints it on a bare-metal target and
`wasm-smoke` executes B-LTA validation in the compiled module. Probe memory/work
ceilings are test execution accounts.
Generated `.tar.gz` bundles remain local artifacts; Git contains
the reviewable sources, selected fixtures, independent expected bytes, expected conclusions and provenance.
The full workspace CLI suite requires native libxmlsec1 built from a `donors/xmlsec`
checkout of its newest release. With that checkout, the macOS readiness commands are:

```sh
XMLSEC1_SOURCE_DIR="$PWD/donors/xmlsec" XMLSEC1_PREFIX="$PWD/.tools/xmlsec1-pr" XMLSEC1_MODERN_ORACLE=1 cargo run -p xml-sec-tools -- install-xmlsec1
XMLSEC1_BIN="$PWD/.tools/xmlsec1-pr/bin/xmlsec1" OPENSSL_BIN="$PWD/.tools/xmlsec1-pr/bin/openssl" DYLD_LIBRARY_PATH="$PWD/.tools/xmlsec1-pr/lib" cargo nextest run --workspace --no-fail-fast --status-level fail --final-status-level fail
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo test --doc --workspace
cargo nextest run -p xml-sec-xades --all-features
cargo clippy -p xml-sec-xades --all-features --all-targets -- -D warnings
```

Alloc-only checks use the host/thumb commands above. The additional native oracle is
an isolated test dependency; it does not change the frozen fixtures or Rust runtime.

## Standards, profile disagreement and existing work

- [Filter2 Recommendation, §§3.3–3.4](https://www.w3.org/TR/2002/REC-xmldsig-filter2-20021108/):
  context, ordered set operations, subtree expansion and intersection with input.
- [C14N 1.1, §§2.3–2.4](https://www.w3.org/TR/2008/REC-xml-c14n11-20080502/):
  subset namespace/attribute processing and xml:base fixup.
- [XMLDSig 1.1, §§4.4.3.2, 6.6.3, 8.1.1](https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/):
  digest input, here() and the separation of transformed data from application meaning.
- [ETSI EN 319 132-1 V1.3.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf),
  §4.3.1: Target “shall refer to the Id attribute of the corresponding ds:Signature”.
  §4.4.2 requires the SignedProperties Reference Type. §5.2.2 requires the first
  certificate reference to identify the signer, including its certificate digest.
  These rules determine the Rust negative expectations, not DSS's reported format label.
  `dss-evidence/expectations.json` pins FC/ISC/SAV and overall conclusions separately.
  On the wrong-certificate case DSS matches the root digest while identifying the leaf
  as signer; this and its Target handling are reproducible observations of this exact
  configuration, not a general claim about every DSS policy or version.

The [focused DSS binding investigation](dss-investigation/README.md) reduces these
observations to nine signed inputs and separates a profile-checking gap for Target
from an ISC digest-association error. It also tests StructuralValidation=FAIL.
FC=PASSED and the Baseline-B format label must not be used as a full XAdES
conformance verdict. In particular, generic ISC may find a signer in a later Cert
reference while XAdES separately requires that the first reference identify it.

Arbitrary Filter2 projections deliberately have `TransformedData` coverage in the existing
Rust API. Even subtracting just Signature cannot satisfy `expected_targets` automatically.
This is conservative application-proof behavior, not an octet interoperability failure.
The positive ID-reference and wrapping examples demonstrate identity-based expected-target
checking when complete content coverage is provable. Replay exposes the authenticated
transformed octets for a consumer's separate content contract; no acceptance bypass is used.

Reuse assessment: this adds XML corpus/evidence tooling only, no new signature primitive,
certificate engine, C14N, transform or XAdES implementation. Existing work was inspected:

- [#102 — closed XPath/Filter2 implementation](https://github.com/structured-world/xml-sec/issues/102)
  and `tests/xpath_transform_integration.rs`: reused rather than reimplemented.
- [#243 — closed B-B adapter](https://github.com/structured-world/xml-sec/issues/243),
  `crates/xml-sec-xades/tests/basic.rs`, and its generator: existing negative expectations reused.
- [#221 — closed authenticated replay](https://github.com/structured-world/xml-sec/issues/221):
  existing verified-session API used for every authenticated replay.
- [#248 — independent reference/signature outcomes](https://github.com/structured-world/xml-sec/issues/248):
  the signature is verified first, then every Reference reports its own outcome.
- [#250 — verification/import isolation](https://github.com/structured-world/xml-sec/issues/250)
  and [#282 — complete XAdES levels](https://github.com/structured-world/xml-sec/issues/282):
  existing boundaries; this corpus does not close them.

No duplicate backlog was created. Trust in this package means only the explicitly supplied
synthetic root at the fixed test instant. No legal qualification follows from that path
or from `all_requirements_met()`.
