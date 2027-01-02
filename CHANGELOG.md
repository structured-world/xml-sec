# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.14.0](https://github.com/structured-world/xml-sec/compare/v0.13.0...v0.14.0) - 2027-01-02

### Added

- [**breaking**] adopt signature primitives 0.38 ([#663](https://github.com/structured-world/xml-sec/pull/663))
  - the structured-* types in the public API are those of release 0.38; a caller that passes them has to depend on that release.
- *(sdk)* check JWS with the CMS provider ([#659](https://github.com/structured-world/xml-sec/pull/659))

### Documentation

- replace wallet links with foundation funding ([#660](https://github.com/structured-world/xml-sec/pull/660))

## [0.13.0](https://github.com/structured-world/xml-sec/compare/v0.12.0...v0.13.0) - 2027-01-02

### Added

- *(policy)* [**breaking**] separate OCSP hash permissions ([#657](https://github.com/structured-world/xml-sec/pull/657))
  - KeyTrustPolicy now controls OCSP identification through ocsp_cert_id_digests and ocsp_responder_by_key instead of verification digest_algorithms. Strict profiles accept responders named by key. Use the new fields or explicit digest denials to restrict OCSP identification.
- *(xades)* [**breaking**] judge newer methods and tokens beside broken ones ([#653](https://github.com/structured-world/xml-sec/pull/653))
  - SelectedSignatureMethod has the new field has_context, since one URI names Ed448 with and without a context.
- *(sdk)* [**breaking**] validate signed documents with one call ([#651](https://github.com/structured-world/xml-sec/pull/651))
  - the public API of `xml-sec` and `xml-sec-xades` takes and returns the types of `structured-*` 0.37; an application that names those crates directly moves to the same version.
- *(xslt)* use the engine crate in the core ([#646](https://github.com/structured-world/xml-sec/pull/646))

### Fixed

- *(xades)* report every unread part ([#655](https://github.com/structured-world/xml-sec/pull/655))

## [0.12.0](https://github.com/structured-world/xml-sec/compare/v0.11.0...v0.12.0) - 2026-12-30

### Added

- *(xmlsec1)* [**breaking**] follow master's klass registries ([#644](https://github.com/structured-world/xml-sec/pull/644))
- *(xslt)* package the engine on its own ([#638](https://github.com/structured-world/xml-sec/pull/638))
- *(xmlsec1)* [**breaking**] follow libxmlsec1 master ([#637](https://github.com/structured-world/xml-sec/pull/637))
- *(xmlenc)* [**breaking**] encrypt and decrypt while reading ([#634](https://github.com/structured-world/xml-sec/pull/634))
- *(xmlsec1)* follow libxmlsec1 1.3.14 and the 1.4 API ([#633](https://github.com/structured-world/xml-sec/pull/633))
- *(xmldsig)* [**breaking**] sign and verify while reading ([#621](https://github.com/structured-world/xml-sec/pull/621))

## [0.11.0](https://github.com/structured-world/xml-sec/compare/v0.10.1...v0.11.0) - 2026-12-26

### Added

- *(xades)* sign and verify the files of ASiC containers ([#602](https://github.com/structured-world/xml-sec/pull/602))
- *(xmlsec1)* [**breaking**] follow libxmlsec1 master ([#614](https://github.com/structured-world/xml-sec/pull/614))
- *(xades)* [**breaking**] read the trusted-list profile from the verified session ([#598](https://github.com/structured-world/xml-sec/pull/598))
- *(xmlsec1)* [**breaking**] stylesheet resources through the caller's callbacks ([#591](https://github.com/structured-world/xml-sec/pull/591))

### Fixed

- *(xmlsec1)* decrypt with the key the encryption method holds ([#611](https://github.com/structured-world/xml-sec/pull/611))
- *(xml)* normalize CDATA and comment line ends; check DCC offline ([#595](https://github.com/structured-world/xml-sec/pull/595))
- *(xml-input)* bound UTF-8 and US-ASCII input before validating it ([#589](https://github.com/structured-world/xml-sec/pull/589))
- *(xmldsig)* [**breaking**] follow libxmlsec1 master and RFC 9231bis v12 ([#580](https://github.com/structured-world/xml-sec/pull/580))

## [0.10.1](https://github.com/structured-world/xml-sec/compare/v0.10.0...v0.10.1) - 2026-12-12

### Added

- *(xmlsec1)* private RSA and DSA key values and accounted detached payloads ([#564](https://github.com/structured-world/xml-sec/pull/564))

## [0.10.0](https://github.com/structured-world/xml-sec/compare/v0.9.0...v0.10.0) - 2026-12-12

### Added

- *(xmlsec1)* define the EdDSA, ML-DSA and SLH-DSA klasses ([#562](https://github.com/structured-world/xml-sec/pull/562))
- *(xmldsig)* [**breaking**] write libxmlsec1's historical relationship output ([#558](https://github.com/structured-world/xml-sec/pull/558))

## [0.9.0](https://github.com/structured-world/xml-sec/compare/v0.8.0...v0.9.0) - 2026-12-09

### Added

- *(xmldsig)* [**breaking**] compare selected keys under the current query execution ([#553](https://github.com/structured-world/xml-sec/pull/553))
- *(xmlsec1)* define the XSLT transform klass ([#551](https://github.com/structured-world/xml-sec/pull/551))
- *(integer)* [**breaking**] move big-number arithmetic into the core and define the bn.h and Win32 APIs ([#549](https://github.com/structured-world/xml-sec/pull/549))

## [0.8.0](https://github.com/structured-world/xml-sec/compare/v0.7.0...v0.8.0) - 2026-12-08

### Added

- *(ledger)* classify every item from what the implementation does ([#548](https://github.com/structured-world/xml-sec/pull/548))
- build the libxmlsec1 oracle from its newest release and master ([#546](https://github.com/structured-world/xml-sec/pull/546))
- *(xmldsig)* [**breaking**] dereference fragments of external resources by policy ([#544](https://github.com/structured-world/xml-sec/pull/544))
- build the oracles from their newest release and follow libxmlsec1 to 1f65a530 ([#541](https://github.com/structured-world/xml-sec/pull/541))
- *(provider)* [**breaking**] decide RSA-1.5 recoveries by the content work alone ([#540](https://github.com/structured-world/xml-sec/pull/540))
- *(xmlsec1)* [**breaking**] check the library ABI on every platform and move the oracle to e62d797e ([#537](https://github.com/structured-world/xml-sec/pull/537))
- list the external resources an operation needs ([#535](https://github.com/structured-world/xml-sec/pull/535))
- *(xmlsec1)* [**breaking**] qualify the libxmlsec1 example programs ([#532](https://github.com/structured-world/xml-sec/pull/532))
- *(xmlsec1)* [**breaking**] custom transform klasses inside core operations ([#528](https://github.com/structured-world/xml-sec/pull/528))
- *(xades)* [**breaking**] second archive timestamp over a pre-EN XAdES-A ([#526](https://github.com/structured-world/xml-sec/pull/526))
- *(xades)* [**breaking**] TS 101 903 levels, historical vocabularies and evidence records ([#523](https://github.com/structured-world/xml-sec/pull/523))
- *(xades)* [**breaking**] Manifest entries with transforms and supplied Manifests ([#525](https://github.com/structured-world/xml-sec/pull/525))
- *(xades)* [**breaking**] compare signature creation with EU DSS per test class ([#520](https://github.com/structured-world/xml-sec/pull/520))

### Fixed

- *(provider)* verify RSA-PSS certificates in the FIPS provider ([#530](https://github.com/structured-world/xml-sec/pull/530))

## [0.7.0](https://github.com/structured-world/xml-sec/compare/v0.6.0...v0.7.0) - 2026-11-26

### Added

- *(policy)* [**breaking**] XAdES profile chain and policy denials ([#510](https://github.com/structured-world/xml-sec/pull/510))
- *(policy)* [**breaking**] follow libxmlsec1 to f7e823e2 ([#503](https://github.com/structured-world/xml-sec/pull/503))
- *(xmlsec1)* [**breaking**] xsPolicyRestrict and ChaCha20 ciphers in the C library ([#497](https://github.com/structured-world/xml-sec/pull/497))
- *(xmlsec1)* [**breaking**] ML-KEM key transport and HMAC signatures in the C library ([#496](https://github.com/structured-world/xml-sec/pull/496))
- *(xmlsec1)* [**breaking**] agree on keys in AgreementMethod ([#495](https://github.com/structured-world/xml-sec/pull/495))
- *(xmlsec1)* derive DerivedKey keys in the encryption context ([#494](https://github.com/structured-world/xml-sec/pull/494))
- *(xmldsig)* generate exclusive canonicalization, honour implicit one and declined recipients ([#488](https://github.com/structured-world/xml-sec/pull/488))
- *(xmlsec1)* add the signature and encryption contexts ([#491](https://github.com/structured-world/xml-sec/pull/491))
- *(xmlsec1)* classify the backend tier and C exclusions ([#483](https://github.com/structured-world/xml-sec/pull/483))
- *(xmlsec1)* add the X.509 store and certificate key data ([#482](https://github.com/structured-world/xml-sec/pull/482))
- *(xmldsig)* verify PTB digital calibration certificates by their rings ([#481](https://github.com/structured-world/xml-sec/pull/481))
- *(xmldsig)* [**breaking**] follow upstream libxmlsec1 master's PQ, context and ML-KEM forms ([#478](https://github.com/structured-world/xml-sec/pull/478))
- *(xmlsec1)* [**breaking**] follow upstream master on the libxmlsec1 C surface ([#468](https://github.com/structured-world/xml-sec/pull/468))
- *(policy)* let a policy refuse to digest a Reference with no data ([#469](https://github.com/structured-world/xml-sec/pull/469))
- *(tools)* build the libxmlsec1 oracle from upstream master by default ([#467](https://github.com/structured-world/xml-sec/pull/467))
- *(xmlsec1)* add keys, KeyInfo, templates and signature transforms on the owned tree ([#466](https://github.com/structured-world/xml-sec/pull/466))
- *(key-manager)* [**breaking**] import keys and edit trees on the shared primitives ([#463](https://github.com/structured-world/xml-sec/pull/463))
- *(xmlsec1)* [**breaking**] own document tree for the libxmlsec1 surface, no libxml2 ([#454](https://github.com/structured-world/xml-sec/pull/454))
- *(xmlsec1)* add error, I/O, library state and crypto table compatibility ([#450](https://github.com/structured-world/xml-sec/pull/450))
- *(xmlsec1)* add the libxmlsec1 transform, key-data and extension ABI ([#448](https://github.com/structured-world/xml-sec/pull/448))
- *(xmldsig)* [**breaking**] verify through the caller's provider alone ([#445](https://github.com/structured-world/xml-sec/pull/445))
- *(libxml2)* operate on a caller's libxml2 document in place ([#444](https://github.com/structured-world/xml-sec/pull/444))
- *(capi)* [**breaking**] add key lookup callbacks to verify and decrypt ([#438](https://github.com/structured-world/xml-sec/pull/438))
- *(capi)* [**breaking**] add a clean C ABI over the policy-bound API ([#433](https://github.com/structured-world/xml-sec/pull/433))
- *(policy)* [**breaking**] share policy snapshots and audit every operation ([#431](https://github.com/structured-world/xml-sec/pull/431))

### Fixed

- *(xmlsec1)* refuse content replacement between related nodes ([#476](https://github.com/structured-world/xml-sec/pull/476))
- *(capi)* resolve lookup-supplied wrap and preset keys ([#442](https://github.com/structured-world/xml-sec/pull/442))
- *(policy)* audit the OAEP digest and mask a key transport admits ([#436](https://github.com/structured-world/xml-sec/pull/436))

### Performance

- *(xmldsig)* verify each certificate signature once per operation ([#499](https://github.com/structured-world/xml-sec/pull/499))

## [0.6.0](https://github.com/structured-world/xml-sec/compare/v0.5.1...v0.6.0) - 2026-11-07

### Added

- *(xades)* [**breaking**] create RenewedDigestsV2 before an archive timestamp ([#424](https://github.com/structured-world/xml-sec/pull/424))
- *(xades)* add and renew archive timestamps for B-LTA ([#422](https://github.com/structured-world/xml-sec/pull/422))
- *(xades)* add validation data to reach B-LT ([#420](https://github.com/structured-world/xml-sec/pull/420))
- *(xades)* augment B-B signatures to B-T ([#416](https://github.com/structured-world/xml-sec/pull/416))
- *(xades)* create B-B signatures and countersignatures ([#412](https://github.com/structured-world/xml-sec/pull/412))
- *(compat)* record and check the libxmlsec1 binary ABI baseline ([#409](https://github.com/structured-world/xml-sec/pull/409))

### Fixed

- *(document)* carry node identities across committed mutations ([#418](https://github.com/structured-world/xml-sec/pull/418))

## [0.5.1](https://github.com/structured-world/xml-sec/compare/v0.5.0...v0.5.1) - 2026-11-05

### Documentation

- *(xml)* describe the parser that enforces limits and builds the tree ([#388](https://github.com/structured-world/xml-sec/pull/388))

### Performance

- *(xml)* size the xmloxide node arena by nodes, not bytes ([#402](https://github.com/structured-world/xml-sec/pull/402))
- *(xmlenc)* release the parsed CipherValue before decryption ([#399](https://github.com/structured-world/xml-sec/pull/399))
- *(xml)* build the semantic tree as roxmltree parses ([#396](https://github.com/structured-world/xml-sec/pull/396))
- *(xml)* reuse the parser's attribute list ([#394](https://github.com/structured-world/xml-sec/pull/394))
- *(c14n)* reuse the namespace declaration list ([#392](https://github.com/structured-world/xml-sec/pull/392))
- *(xml)* build the semantic tree as xmloxide parses ([#386](https://github.com/structured-world/xml-sec/pull/386))
- *(xml)* one lexical pass before the parser ([#381](https://github.com/structured-world/xml-sec/pull/381))
- *(xslt)* project only changed bindings and uninterned values into SXD ([#380](https://github.com/structured-world/xml-sec/pull/380))

## [0.5.0](https://github.com/structured-world/xml-sec/compare/v0.4.1...v0.5.0) - 2026-11-03

### Added

- *(provider)* [**breaking**] admit digest state and type its refusals ([#364](https://github.com/structured-world/xml-sec/pull/364))

### Performance

- *(xslt)* build node-set input without a second parse ([#378](https://github.com/structured-world/xml-sec/pull/378))
- *(xslt)* evaluate XPath without rebuilding its context per call ([#374](https://github.com/structured-world/xml-sec/pull/374))
- *(xslt)* node paths without a sibling scan inside XPath functions ([#372](https://github.com/structured-world/xml-sec/pull/372))
- hash arena identities without SipHash in content tables ([#370](https://github.com/structured-world/xml-sec/pull/370))
- *(xmldsig)* execute each signed Reference's transforms once ([#369](https://github.com/structured-world/xml-sec/pull/369))
- *(xslt)* run a 16384-item transform within default limits ([#366](https://github.com/structured-world/xml-sec/pull/366))

## [0.4.1](https://github.com/structured-world/xml-sec/compare/v0.4.0...v0.4.1) - 2026-11-01

### Added

- *(xmldsig)* verify DSTU 4145 signatures ([#360](https://github.com/structured-world/xml-sec/pull/360))

### Fixed

- *(pq)* clear SHAKE state on drop ([#361](https://github.com/structured-world/xml-sec/pull/361))

### Performance

- *(xmldsig)* stream final Base64, hash externals once ([#357](https://github.com/structured-world/xml-sec/pull/357))

## [0.4.0](https://github.com/structured-world/xml-sec/compare/v0.3.0...v0.4.0) - 2026-11-01

### Added

- *(xades)* validate B-T, B-LT and B-LTA ([#351](https://github.com/structured-world/xml-sec/pull/351))
- *(x509)* evaluate delta CRLs and cut verify overhead ([#350](https://github.com/structured-world/xml-sec/pull/350))
- *(cms)* add CMS signature provider ([#343](https://github.com/structured-world/xml-sec/pull/343))
- [**breaking**] build XMLDSig verification without std ([#331](https://github.com/structured-world/xml-sec/pull/331))
- *(xmldsig)* expose KeyInfo candidates of verified signatures ([#329](https://github.com/structured-world/xml-sec/pull/329))
- *(xmldsig)* [**breaking**] stream detached payloads into sessions ([#328](https://github.com/structured-world/xml-sec/pull/328))
- *(xmldsig)* [**breaking**] verify the signature before references ([#326](https://github.com/structured-world/xml-sec/pull/326))

### Fixed

- *(interop)* stop pinning the XAdES corpus to a commit ([#337](https://github.com/structured-world/xml-sec/pull/337))

### Performance

- *(xmldsig)* sign with one document parse ([#353](https://github.com/structured-world/xml-sec/pull/353))
- *(cli)* parse sign and verify input once ([#339](https://github.com/structured-world/xml-sec/pull/339))

## [0.3.0](https://github.com/structured-world/xml-sec/compare/v0.2.0...v0.3.0) - 2026-10-27

### Added

- *(xmldsig)* [**breaking**] split verification from signing ([#320](https://github.com/structured-world/xml-sec/pull/320))
- *(api)* [**breaking**] bind Rust operations to policy ([#267](https://github.com/structured-world/xml-sec/pull/267))

### Documentation

- qualify public API and migration guides ([#271](https://github.com/structured-world/xml-sec/pull/271))

### Fixed

- *(xml)* charge only declared entities to the expansion ceiling ([#312](https://github.com/structured-world/xml-sec/pull/312))
- *(cli)* select the encrypted node in --xml-data ([#300](https://github.com/structured-world/xml-sec/pull/300))
- *(xslt)* skip unused function registry setup ([#288](https://github.com/structured-world/xml-sec/pull/288))
- *(interop)* make corpus execution reproducible ([#285](https://github.com/structured-world/xml-sec/pull/285))

### Performance

- *(bench)* compare against competitors at CLI and library level ([#314](https://github.com/structured-world/xml-sec/pull/314))
- *(xmlenc)* decrypt without redundant document parses ([#307](https://github.com/structured-world/xml-sec/pull/307))
- *(xmldsig)* sign without reparsing each step ([#305](https://github.com/structured-world/xml-sec/pull/305))
- *(xslt)* resolve per-call static work once ([#297](https://github.com/structured-world/xml-sec/pull/297))
- *(xslt)* add phase and reuse measurements ([#260](https://github.com/structured-world/xml-sec/pull/260))

### Refactored

- *(key-manager)* [**breaking**] read PKCS#12 with the shared reader ([#323](https://github.com/structured-world/xml-sec/pull/323))
- *(security)* [**breaking**] qualify orchestration lint ([#294](https://github.com/structured-world/xml-sec/pull/294))
- *(xslt)* qualify compiler and runtime ([#293](https://github.com/structured-world/xml-sec/pull/293))
- *(xml)* [**breaking**] qualify kernels and group ci ([#289](https://github.com/structured-world/xml-sec/pull/289))
- *(pkix)* [**breaking**] use shared spki framing ([#283](https://github.com/structured-world/xml-sec/pull/283))

### Documentation

- Add executable policy-bound and low-level API examples, expected-target
  verification, schema v1 reference, restrictive deployment runbook and
  libxmlsec1 migration guide.
- Document provider capability and compatibility boundaries without claiming
  C source/ABI compatibility or a 1.0 release. The policy-bound facade and typed
  umbrella error changes after 0.2.0 remain unreleased until publication.

## [0.2.0](https://github.com/structured-world/xml-sec/compare/v0.1.23...v0.2.0) - 2026-10-21

### Added

- *(xmldsig)* [**breaking**] execute the XSLT transform ([#254](https://github.com/structured-world/xml-sec/pull/254))
- *(xades)* add XAdES B-B adapter crate ([#245](https://github.com/structured-world/xml-sec/pull/245))
- *(provider)* [**breaking**] stream canonical bytes into reference digests ([#241](https://github.com/structured-world/xml-sec/pull/241))

## [0.1.23](https://github.com/structured-world/xml-sec/compare/v0.1.22...v0.1.23) - 2026-10-18

### Added

- *(dsig)* fund scoped reference queries ([#235](https://github.com/structured-world/xml-sec/pull/235))
- *(xml)* inspect original expanded QNames ([#234](https://github.com/structured-world/xml-sec/pull/234))
- *(xml)* inspect scoped XSD integers ([#232](https://github.com/structured-world/xml-sec/pull/232))
- *(dsig)* retain selected-key receipts ([#229](https://github.com/structured-world/xml-sec/pull/229))
- *(dsig)* expose original hash uses ([#228](https://github.com/structured-world/xml-sec/pull/228))
- *(xml)* add scoped scalar inspection ([#226](https://github.com/structured-world/xml-sec/pull/226))
- add authenticated reference replay ([#225](https://github.com/structured-world/xml-sec/pull/225))
- *(config)* add explicit policy configuration ([#220](https://github.com/structured-world/xml-sec/pull/220))
- *(policy)* add profiles and shared PKIX ([#218](https://github.com/structured-world/xml-sec/pull/218))

### Fixed

- *(security)* protect owned encryption secrets ([#214](https://github.com/structured-world/xml-sec/pull/214))

### Performance

- *(dsig)* store node sets as ranges, vectors or bitsets ([#237](https://github.com/structured-world/xml-sec/pull/237))

### Refactored

- *(dsig)* validate SPKI keys with the structured PKIX readers ([#239](https://github.com/structured-world/xml-sec/pull/239))

## [0.1.22](https://github.com/structured-world/xml-sec/compare/v0.1.21...v0.1.22) - 2026-10-11

### Added

- *(xmlenc)* complete donor corpus support ([#210](https://github.com/structured-world/xml-sec/pull/210))

### Performance

- add reproducible security benchmarks ([#208](https://github.com/structured-world/xml-sec/pull/208))

## [0.1.21](https://github.com/structured-world/xml-sec/compare/v0.1.20...v0.1.21) - 2026-10-10

### Added

- *(crypto)* add experimental ML-KEM ([#206](https://github.com/structured-world/xml-sec/pull/206))
- *(xml)* unify same-document ID resolution ([#200](https://github.com/structured-world/xml-sec/pull/200))
- support OPC relationship transforms ([#197](https://github.com/structured-world/xml-sec/pull/197))

### Documentation

- *(crypto)* run ML-DSA provider example ([#204](https://github.com/structured-world/xml-sec/pull/204))

## [0.1.20](https://github.com/structured-world/xml-sec/compare/v0.1.19...v0.1.20) - 2026-10-07

### Added

- *(xslt)* enforce resolver grants ([#195](https://github.com/structured-world/xml-sec/pull/195))
- *(xmlenc)* complete key establishment ([#193](https://github.com/structured-world/xml-sec/pull/193))
- *(xmldsig)* implement rsa-pss ([#191](https://github.com/structured-world/xml-sec/pull/191))
- *(pkcs11)* add opaque external keys ([#186](https://github.com/structured-world/xml-sec/pull/186))

### Fixed

- *(dsa)* validate imports and prove interoperability ([#189](https://github.com/structured-world/xml-sec/pull/189))

## [0.1.19](https://github.com/structured-world/xml-sec/compare/v0.1.18...v0.1.19) - 2026-10-05

### Added

- add policy-gated legacy algorithms ([#183](https://github.com/structured-world/xml-sec/pull/183))

## [0.1.18](https://github.com/structured-world/xml-sec/compare/v0.1.17...v0.1.18) - 2026-10-03

### Added

- *(crypto)* add AWS-LC FIPS provider ([#181](https://github.com/structured-world/xml-sec/pull/181))
- *(xmldsig)* add modern signature algorithms ([#179](https://github.com/structured-world/xml-sec/pull/179))
- *(xmldsig)* add verification evidence ([#175](https://github.com/structured-world/xml-sec/pull/175))
- *(x509)* require explicit key authorization ([#173](https://github.com/structured-world/xml-sec/pull/173))
- *(keys)* add caller-owned key inventory ([#170](https://github.com/structured-world/xml-sec/pull/170))

### Fixed

- *(xmldsig)* validate HMAC before reference work ([#177](https://github.com/structured-world/xml-sec/pull/177))

## [0.1.17](https://github.com/structured-world/xml-sec/compare/v0.1.16...v0.1.17) - 2026-09-29

### Added

- *(xslt)* implement standalone XSLT engine

### Fixed

- *(xml)* expose bounded trusted decoding
- *(xmldsig)* raise node-set capacity

## [0.1.16](https://github.com/structured-world/xml-sec/compare/v0.1.15...v0.1.16) - 2026-08-29

### Added

- *(xmldsig)* cover Second Edition corpus

### Fixed

- *(xmlenc)* identify rejected OAEP input
- *(xmlenc)* preserve rejected MGF URI
- *(xmlenc)* preserve OAEP API contract
- *(xmlenc)* honor explicit legacy OAEP MGF
- *(xmldsig)* unify signing preparation
- *(xmldsig)* preserve reference context
- *(operation)* preserve bounded evidence
- *(operation)* enforce execution invariants

### Refactored

- compile authenticated operations

## [0.1.15](https://github.com/structured-world/xml-sec/compare/v0.1.14...v0.1.15) - 2026-08-28

### Added

- *(cli)* select XML backend at runtime
- *(xml)* select compiled backends at runtime
- *(xml)* complete backend semantic parity
- *(xmldsig)* complete 1.1 interoperability

### Documentation

- *(crypto)* clarify key handling contracts

### Fixed

- *(cli)* decrypt traditional DSA PEM
- *(cli)* decrypt encrypted SEC1 PEM
- *(xmldsig)* harden key material handling
- *(cli)* decrypt traditional RSA PEM
- *(xml)* preserve backend semantic contracts
- *(xml)* preserve runtime backend semantics
- *(cli)* classify HMAC key support
- *(xml)* close parser and key boundary gaps
- *(xmldsig)* harden key fallback handling
- *(cli)* align key material handling
- *(xmldsig)* honor policy and SHA-224
- *(cli)* skip unused key info resolution
- *(xmldsig)* enforce materialization budgets
- *(xmldsig)* harden key info traversal
- *(xml)* harden metadata processing
- *(xmldsig)* complete key source handling
- *(xml)* preserve folded source ranges
- *(xmldsig)* secure key metadata handling
- *(xmldsig)* close interoperability gaps
- *(xmldsig)* complete reviewed interop paths
- *(xmldsig)* complete reviewed key paths
- *(xmldsig)* honor compatibility boundaries
- *(xmldsig)* bound key reference expansion
- *(xmldsig)* enforce compatibility contracts

### Refactored

- *(xmldsig)* unify key info traversal
- *(xml)* add selectable backends

## [0.1.14](https://github.com/structured-world/xml-sec/compare/v0.1.13...v0.1.14) - 2026-08-27

### Added

- *(xml)* add selectable parser backend

### Fixed

- *(xml)* bound preflight and signing work
- *(xml)* complete lexical preflight
- *(xml)* align preflight semantics
- *(xml)* preserve parser policy boundaries
- *(xml)* enforce parser policy boundaries
- *(xml)* unify bounded parser behavior
- *(xml)* align parser policy boundaries
- *(xml)* enforce parser policy end to end
- *(xml)* enforce parser policy budgets
- *(tests)* tighten Phaos corpus checks
- *(xml)* close resource accounting gaps
- *(xml)* account for validation text merges
- *(xml)* preserve staged parser limits
- *(xml)* enforce parser policy boundaries
- *(xml)* bound cumulative parser work
- *(xml)* enforce retained operation limits
- *(xmldsig)* preflight signing mutations
- *(xml)* bound and streamline adapters
- make document and release flows atomic
- close document and release gaps
- *(xml)* enforce owned document invariants
- *(compat)* reject ambiguous evidence names
- *(compat)* align behavioral evidence
- *(compat)* validate evidence invariants
- *(compat)* parse evidence as Rust items
- *(compat)* harden behavior evidence
- *(xmldsig)* unify same-document ID semantics
- *(compat)* align donor behavior contracts

### Refactored

- *(xml)* add owned document boundary

### Added

- Deterministic libxmlsec1 1.3.13 behavioral compatibility ledger with executable policy and CLI evidence

### Changed

- Ship the native `xmlsec1` CLI from the same `xml-sec` crate as the Rust library

## [0.1.13](https://github.com/structured-world/xml-sec/compare/v0.1.12...v0.1.13) - 2026-08-24

### Fixed

- *(xmldsig)* preflight key source policy
- *(xmldsig)* unify key candidate preflight
- *(policy)* preflight xpath namespaces
- *(policy)* preflight bounded materialization
- *(policy)* align resource boundary accounting
- *(xmldsig)* account raw retrieval XPath bytes
- *(xmldsig)* preserve policy budget semantics
- *(xmldsig)* budget certificates before parsing
- *(xmlenc)* enforce key candidate budget
- *(policy)* bound signing key resources
- *(policy)* share transform operation budgets
- *(policy)* share signing resource budgets
- *(policy)* enforce signing and key budgets
- *(xmldsig)* type mutation policy failures
- *(xmldsig)* account for digest placeholders
- *(xmldsig)* validate signing templates
- *(policy)* preserve XPath work budgets
- *(xmldsig)* align builder policy paths
- *(policy)* close resolver budget bypasses
- *(policy)* bound X.509 candidate expansion
- *(policy)* enforce public resource boundaries
- *(policy)* enforce review invariants
- *(policy)* close review enforcement gaps
- *(policy)* close enforcement gaps
- *(crypto)* enforce provider capabilities

### Performance

- *(xpath)* reject invalid programs early

### Refactored

- *(policy)* unify operation enforcement
- *(crypto)* complete provider contract

## [0.1.12](https://github.com/structured-world/xml-sec/compare/v0.1.11...v0.1.12) - 2026-08-22

### Added

- *(cli)* add native xmlsec1 command

### Fixed

- *(cli)* decrypt first embedded payload
- *(cli)* bound lax key selection
- *(cli)* bound key candidate work
- *(xmldsig)* preserve digest dependencies
- *(xmldsig)* track mutable signing values
- *(cli)* preserve verification dependencies
- *(cli)* close dependency review gaps
- *(cli)* close resource tracking gaps
- *(xmldsig)* complete manifest processing
- *(cli)* harden bounded manifest handling
- *(cli)* harden compatibility edge cases
- *(xmlenc)* type candidate budget exhaustion
- *(cli)* resolve compatibility review
- *(cli)* harden input and key handling
- *(xml)* enforce UTF-16 byte order
- *(xml)* normalize transcoded declarations
- *(cli)* clarify option applicability
- *(cli)* validate signing key identity
- *(cli)* bound key candidate processing
- *(cli)* bound lax key selection
- *(xmlenc)* bound recipient key search
- *(cli)* bound certificate sources
- *(cli)* fail strict verification key errors
- *(xmlenc)* process decrypt candidates lazily
- *(cli)* bound certificate and RSA inputs
- *(cli)* validate configured trust inputs
- *(xmlenc)* bound authenticated key retries
- *(cli)* bound key candidate processing
- *(cli)* validate compound key inputs
- *(cli)* harden verification key search
- *(xmldsig)* bound synthesized XML parses
- *(cli)* enforce mutation boundaries
- *(cli)* preserve positional sentinels
- *(ledger)* harden compatibility invariants
- *(cli)* tighten capability ledger checks
- *(cli)* enforce donor input contracts
- *(cli)* harden compatibility contracts
- *(ledger)* normalize capability metadata
- *(ledger)* preserve conditional availability
- *(ledger)* inventory omitted donor surface
- *(ledger)* preserve complete donor surface
- *(ledger)* complete C surface extraction
- *(ledger)* fail closed on donor drift

### Refactored

- *(cli)* clarify diagnostic routing

## [0.1.11](https://github.com/structured-world/xml-sec/compare/v0.1.10...v0.1.11) - 2026-08-13

### Added

- *(xmldsig)* complete Merlin interop

### Fixed

- *(xmldsig)* enforce verification invariants
- *(x509)* enforce issuer key contracts
- *(xmldsig)* address review invariants

### Changed

- *(xmldsig)* rename the curve-specific ECDSA `SignatureAlgorithm` variants to
  `EcdsaSha256` and `EcdsaSha384`; add legacy `DsaSha1` and `HmacSha1` variants
- *(xmldsig)* add `SignedInfo::hmac_output_length_bits` and make
  `SignatureAlgorithm` and `SignedInfo` non-exhaustive
- *(xmldsig)* enforce operation key-strength policy consistently for direct and
  resolver-produced built-in verification keys
- *(crypto)* use the hardened pure-Rust `sad-rsa` backend for RSA private operations

## [0.1.10](https://github.com/structured-world/xml-sec/compare/v0.1.9...v0.1.10) - 2026-08-04

### Added

- *(xmldsig)* complete transform coverage
- *(xmlenc)* add encryption pipeline

### Documentation

- *(xmldsig)* clarify Manifest validity
- *(xmldsig)* validate guide API links
- *(xmlenc)* distinguish OAEP defaults
- *(xmlenc)* compile guide examples
- sharpen project positioning
- normalize guide endings
- actualize feature coverage
- *(xmldsig)* clarify xpath work ceiling
- *(xmldsig)* clarify implicit xml namespace
- *(c14n)* explain orphan axis serialization
- *(tests)* document donor workflow contracts
- *(fixtures)* preserve donor artifacts verbatim
- *(xmlenc)* clarify fallible OAEP RNG

### Fixed

- *(xmldsig)* meter child-axis branches
- *(xmldsig)* bound aggregate xpath work
- *(xmldsig)* meter numeric xpath coercions
- *(c14n)* preserve hidden base context
- *(xmldsig)* reject excluded manifests
- *(xmldsig)* accept no-op manifest transform
- *(xmldsig)* bound unauthenticated work
- bound XML string processing
- *(xmldsig)* bound Manifest XPath parsing
- *(xmldsig)* bound XPath projection work
- *(xmldsig)* enforce pipeline budgets
- *(xmldsig)* key XPath identity cache
- *(c14n)* retain hidden inherited base
- *(xmldsig)* encode reserved prefix rule
- *(xmldsig)* preserve Merlin XPath capacity
- *(xmldsig)* retain XPath document identity
- *(xmldsig)* validate XPath XML chars
- *(xmldsig)* budget implicit C14N output
- *(xmldsig)* meter XPath string work
- *(xmldsig)* meter composed XPath scans
- *(xmldsig)* require authenticated manifests
- *(xmldsig)* budget inherited XPath namespaces
- *(xmldsig)* exhaust byte budgets on overflow
- *(build)* gate shared XML validation
- *(xml)* reject forbidden namespace characters
- *(xmldsig)* bound cumulative XPath mirrors
- *(xmldsig)* share cumulative C14N budget
- *(xmldsig)* bound retained C14N outputs
- *(xmldsig)* bound cumulative Base64 work
- *(c14n)* inherit xml id in C14N 1.0
- *(xmldsig)* follow RFC 2045 Base64 decoding
- *(xmldsig)* clear stale binary signature
- *(c14n)* honor hidden xml base context
- *(xmldsig)* use XPath whitespace at boundaries
- *(xmldsig)* preserve Base64 error offsets
- *(xmldsig)* bound Base64 transform memory
- *(c14n)* scope namespace gap state
- *(c14n)* redeclare namespace after gap
- *(xmldsig)* preserve signature identity in c14n
- *(xmldsig)* remap reparsed signature node
- *(xmldsig)* restrict xpath whitespace
- *(xmldsig)* bound xpath mirror storage
- *(xmldsig)* harden xpath resource bounds
- *(xmldsig)* preserve reference errors
- *(xmldsig)* bound aggregate xpath work
- *(xmldsig)* avoid excluded set materialization
- *(xmldsig)* bound xpath namespace storage
- *(xmldsig)* scope xpath input contexts
- *(xmldsig)* validate builder xpath source
- *(xmldsig)* align builder transform cap
- *(xmldsig)* bound xpath expression work
- *(xmldsig)* bound cumulative xpath work
- *(xmldsig)* bound public node set builders
- *(xmldsig)* bound node set materialization
- *(xmldsig)* preserve donor xpath vectors
- *(xmldsig)* validate filter2 cardinality
- *(xmldsig)* bound per-node xpath work
- *(xmldsig)* decode utf16 transform input
- *(xmldsig)* reject invalid namespace uris
- *(xmldsig)* allow filter2 local prefixes
- *(xmldsig)* ignore xpath comments and pis
- *(xmldsig)* bound raw xpath allocation
- *(xmldsig)* bind implicit xml namespace
- *(c14n)* preserve document separators
- *(c14n)* bound xml base fixup chain
- *(xmldsig)* enforce reserved xml binding
- *(xmldsig)* resolve namespaced xpath ids
- *(xmldsig)* reject ambiguous xpath ids
- *(c14n)* stop inheriting xml id
- *(xmldsig)* bound transform chain depth
- *(xmldsig)* preserve xpath operator spacing
- *(xmldsig)* reject xpath prefix shadowing
- *(c14n)* bound xml base inheritance
- *(xmldsig)* adapt XML octets to node sets
- *(xmldsig)* expand Filter2 document roots
- *(xmldsig)* evaluate XPath per input node
- *(xmldsig)* make XPath here semantics explicit
- *(fixtures)* normalize directory import paths
- *(fixtures)* replace directory targets with files
- *(fixtures)* stage donor snapshots atomically
- *(fixtures)* reject corpus root aliases
- *(xmlenc)* defer unsupported key agreement
- *(fixtures)* synchronize donor directories
- *(xmlenc)* validate metadata characters
- *(xmlenc)* align element fragment validation
- *(xmlenc)* bound documents before parsing
- *(xmlenc)* reject empty key names
- *(xmlenc)* bound XML before parsing
- *(build)* gate encryption example

### Performance

- *(xmldsig)* reuse XPath parse identity
- *(xmldsig)* cache XPath document identity

### Refactored

- *(xmldsig)* clarify here context
- *(xmldsig)* name XPath projection modes
- *(xmldsig)* name XPath context modes
- *(xmldsig)* group transform budgets
- *(c14n)* encapsulate serializer tracking
- *(c14n)* clarify omitted element axes
- *(xmldsig)* share base64 normalization
- *(xmlenc)* clarify element validation

## [0.1.9](https://github.com/structured-world/xml-sec/compare/v0.1.8...v0.1.9) - 2026-07-21

### Added

- *(xmlenc)* add decryption pipeline
- *(xmldsig)* cover donor signing templates
- *(xmldsig)* expose signing public key info

### Fixed

- *(xmlenc)* allow element boundary trivia
- *(xmlenc)* select recipient keys in order
- *(xmlenc)* accept direct keys with hints
- *(xmlenc)* preserve exact key identifiers
- *(xmlenc)* harden metadata and replacement
- *(xmlenc)* enforce metadata contracts
- *(xmldsig)* require xmlsec1 add-id support
- *(ci)* harden xmlsec1 test setup
- *(xmldsig)* harden xmlsec1 interop checks
- *(xmldsig)* harden xmlsec1 interop tests
- *(ci)* accept breaking release commits

### Added

- *(xmldsig)* write x509 signing key info

### Fixed

- *(xmldsig)* harden signing key info writer

## [0.1.8](https://github.com/structured-world/xml-sec/compare/v0.1.7...v0.1.8) - 2026-07-10

### Added

- *(xmldsig)* add signing pipeline
- *(xmldsig)* compute signing reference digests
- *(xmldsig)* add XML mutation helpers
- *(xmldsig)* add signature template builders
- *(xmldsig)* resolve X509 selectors
- *(xmldsig)* resolve ECKeyValue keys
- *(xmldsig)* resolve RSAKeyValue keys
- *(xmldsig)* wire default key resolver
- *(xmldsig)* add key resolver configuration
- *(xmldsig)* verify x509 certificate chains

### Documentation

- update implementation dependencies
- *(xmldsig)* clarify ECDSA curve compatibility

### Fixed

- *(xmldsig)* scope signature replacement
- *(xmldsig)* scope signing digest replacement
- *(xmldsig)* import system rng directly
- *(xmldsig)* enable signing entropy feature
- *(xmldsig)* harden signing key operations
- *(xmldsig)* fail closed on skipped values
- *(xmldsig)* preserve value end after empty child
- *(xmldsig)* harden NCName validation
- *(xmldsig)* validate builder XML names
- *(xmldsig)* require every selector match
- *(xmldsig)* match configured chain selectors
- *(xmldsig)* require distinct selector anchor
- *(xmldsig)* select leaf across chain selectors
- *(xmldsig)* enforce selector cert policy
- *(xmldsig)* preserve malformed EC fallback
- *(xmldsig)* preserve invalid ECKeyValue fallback
- *(xmldsig)* preserve ECKeyValue decode failures
- *(xmldsig)* defer malformed ECKeyValue errors
- *(xmldsig)* continue after unusable ECKeyValue
- *(xmldsig)* keep ECKeyValue fallback non-fatal
- *(xmldsig)* bound crypto binary normalization
- *(xmldsig)* distinguish invalid public keys
- *(xmldsig)* validate named key material
- *(xmldsig)* validate rollover root linkage
- *(xmldsig)* replace rollover trust roots
- *(xmldsig)* validate x509 signing authority
- *(xmldsig)* enforce x509 issuer usage

## [0.1.7](https://github.com/structured-world/xml-sec/compare/v0.1.6...v0.1.7) - 2026-06-27

### Added

- *(xmldsig)* build x509 certificate chains

### Fixed

- *(xmldsig)* validate x509 lookup hints
- *(xmldsig)* reject unmatched x509 hints
- *(xmldsig)* canonicalize x509 serial value hex
- *(xmldsig)* match decimal x509 serial hints
- fix xmldsig verification imports for signature v3 PR

### Testing

- *(xmldsig)* cover conflicting x509 hints

## [0.1.6](https://github.com/structured-world/xml-sec/compare/v0.1.5...v0.1.6) - 2026-04-09

### Added

- *(xmldsig)* parse full x509data sub-elements

### Documentation

- *(readme)* add crates and ci badges

### Fixed

- *(xmldsig)* tighten x509 issuer serial parsing
- *(xmldsig)* harden x509data parsing bounds

## [0.1.5](https://github.com/structured-world/xml-sec/compare/v0.1.4...v0.1.5) - 2026-04-09

### Added

- *(xmldsig)* add keyinfo dispatch parsing

### Documentation

- *(xmldsig)* clarify keyinfo lax vs strict behavior
- *(xmldsig)* align verify pipeline rustdoc
- *(xmldsig)* clarify deferred keyinfo consumption
- *(xmldsig)* document whitespace helper and signature checks

### Fixed

- *(xmldsig)* stream digestvalue normalization
- *(xmldsig)* gate keyinfo parse by resolver intent
- *(xmldsig)* address KeyInfo review feedback
- *(xmldsig)* preserve keyvalue qname and whitespace coverage
- *(xmldsig)* restrict eckeyvalue dispatch to dsig11
- *(xmldsig)* allow lax empty x509data parsing
- *(xmldsig)* require supported x509data children
- *(xmldsig)* harden x509data namespace validation
- *(xmldsig)* reject unknown ds children in x509data
- *(xmldsig)* bound keyname text length
- *(xmldsig)* tighten keyinfo and signature child parsing
- *(xmldsig)* harden signature child validation
- *(xmldsig)* cap keyinfo der payload and clarify errors
- *(xmldsig)* harden keyinfo and signature child parsing

### Refactored

- *(xmldsig)* remove unreachable signature child check

### Testing

- *(xmldsig)* isolate signature-child structure regressions
- *(xmldsig)* tighten saml idp fixture coverage
- *(xmldsig)* stabilize saml fixture integration
- *(xmldsig)* add real saml idp integration test

## [0.1.4](https://github.com/structured-world/xml-sec/compare/v0.1.3...v0.1.4) - 2026-04-04

### Added

- *(xmldsig)* process manifest references

### Documentation

- *(xmldsig)* clarify manifest error semantics
- *(xmldsig)* update process_reference rustdoc

### Fixed

- *(xmldsig)* match signed manifests by node identity
- *(xmldsig)* gate manifest processing to signed refs
- *(xmldsig)* refine manifest verdict contract
- *(xmldsig)* harden manifest child validation
- *(xmldsig)* classify manifest precheck failures accurately
- *(xmldsig)* make manifest processing non-fatal
- *(xmldsig)* clarify manifest reference diagnostics

### Testing

- *(xmldsig)* cover signed-object manifest path
- *(xmldsig)* keep accepting-key manifest tests valid
- *(xmldsig)* tighten manifest non-fatal contracts
- *(xmldsig)* decouple manifest fixture from parser

## [0.1.3](https://github.com/structured-world/xml-sec/compare/v0.1.2...v0.1.3) - 2026-04-04

### Fixed

- *(xmldsig)* remove redundant rsa modulus check
- *(xmldsig)* align review feedback on docs and mismatch errors
- *(xmldsig)* tighten p521 checks and docs
- *(xmldsig)* preserve source chain for reference errors

### Refactored

- *(xmldsig)* migrate ring to rustcrypto
- *(test)* make donor vector xml_path required

### Testing

- *(xmldsig)* assert concrete skip outcomes
- *(xmldsig)* clarify x509 skip blocker reasons
- *(xmldsig)* tighten skipped vector guardrails
- *(xmldsig)* document intentional fixture discard pattern
- *(xmldsig)* align donor vector fixture coverage
- *(xmldsig)* validate skip vector fixture paths
- *(xmldsig)* align donor skip case metadata
- *(xmldsig)* use assert_eq for failure count
- *(xmldsig)* skip fixture reads for skipped vectors
- *(xmldsig)* add donor full verification suite accounting

## [0.1.2](https://github.com/structured-world/xml-sec/compare/v0.1.1...v0.1.2) - 2026-03-29

### Added

- *(xmldsig)* add VerifyResult status model
- *(xmldsig)* add VerifyContext builder policies
- *(xmldsig)* add full signature verify pipeline
- *(xmldsig)* add ecdsa signature verification

### Documentation

- *(xmldsig)* document verify ok/err contract
- *(xmldsig)* note fail-fast truncation in verify result
- *(xmldsig)* clarify resolver miss contract
- *(xmldsig)* clarify canonicalized SignedInfo pre-digest semantics
- *(xmldsig)* clarify external uri policy limitation
- *(xmldsig)* clarify manifest fail-closed behavior
- *(readme)* clarify xmldsig verify-only status
- *(xmldsig)* document pipeline structural constraints
- *(xmldsig)* clarify strict der parsing fallback

### Fixed

- *(xmldsig)* preserve decode errors before key lookup
- *(xmldsig)* carry reference index at mismatch source
- *(xmldsig)* fail closed on manifest-typed references
- *(xmldsig)* remove redundant builder must_use attrs
- *(xmldsig)* detect nested manifests in object subtree
- *(xmldsig)* address verifier policy review feedback
- *(xmldsig)* enforce URI and implicit C14N policies
- *(xmldsig)* tighten digest and signature child parsing
- *(xmldsig)* align DigestValue whitespace normalization
- *(xmldsig)* harden SignatureValue text parsing
- *(xmldsig)* tighten verify result and char handling
- *(xmldsig)* tighten signaturevalue limits and module docs
- *(xmldsig)* enforce xml whitespace set in signaturevalue
- *(xmldsig)* bound signaturevalue size and c14n node checks
- *(xmldsig)* return MissingElement when SignedInfo absent
- *(xmldsig)* treat malformed ecdsa signature bytes as invalid
- *(xmldsig)* align signaturevalue base64 whitespace rules
- *(xmldsig)* reject ambiguous signature selection
- *(xmldsig)* classify missing signedinfo as missing element
- *(xmldsig)* enforce signaturevalue structure
- *(xmldsig)* enforce SignedInfo position and uniqueness
- *(xmldsig)* normalize signature value text nodes
- *(xmldsig)* handle empty SignatureValue as present element
- *(xmldsig)* reject non-ecdsa algorithms early
- *(xmldsig)* tighten ecdsa der classification
- *(xmldsig)* cover spki happy path and der parsing
- *(xmldsig)* align signature format error mapping
- *(xmldsig)* retry fixed verifier for ambiguous ecdsa
- *(xmldsig)* prefer raw width and round ec bytes
- *(xmldsig)* harden ecdsa key validation
- *(xmldsig)* handle raw signatures with 0x30 prefix
- *(xmldsig)* harden ecdsa signature parsing

### Performance

- *(xmldsig)* defer key resolution to final verify step

### Refactored

- *(xmldsig)* require URI in ReferenceResult
- *(xmldsig)* reuse per-reference invalid status
- *(xmldsig)* re-export transform uri constants
- *(xmldsig)* mark uri policy type as must-use
- *(xmldsig)* share transform URI constants
- *(xmldsig)* mark verify context as must-use
- *(xmldsig)* relax key resolver object lifetime
- *(xmldsig)* make ascii narrowing explicit
- *(xmldsig)* simplify ascii whitespace byte path
- *(xmldsig)* clarify shared constants and ECDSA flow
- *(xmldsig)* unify signature child parsing

### Testing

- *(xmldsig)* harden verify result API and resolver-miss checks
- *(xmldsig)* assert mismatch reasons in tamper tests
- *(xmldsig)* rename key-not-found status test
- *(xmldsig)* align panic resolver with trait lifetime
- *(xmldsig)* cover nested manifest rejection
- *(xmldsig)* add verify context policy regressions
- *(xmldsig)* reject oversized SignatureValue payloads
- *(xmldsig)* cover non-empty signature without SignedInfo
- *(xmldsig)* make xml decl stripping line-ending agnostic
- *(xmldsig)* cover signature selection guards
- *(xmldsig)* relax ds tag opener parsing in fixtures
- *(xmldsig)* add ecdsa tamper pipeline coverage
- *(xmldsig)* reuse ds-aware helper for SignatureValue mutation
- *(xmldsig)* harden verify pipeline review fixes

## [0.1.1](https://github.com/structured-world/xml-sec/compare/v0.1.0...v0.1.1) - 2026-03-26

### Added

- *(xmldsig)* add RSA signature verification
- *(xmldsig)* add reference verification pipeline
- *(test)* add donor test fixtures and C14N golden file tests
- *(c14n)* add xml:* attr inheritance, C14N 1.1 mode, xml:base URI resolution
- *(xmldsig)* add URI dereference for Reference elements
- *(c14n)* implement XML canonicalization (inclusive + exclusive)
- initial scaffold — Cargo.toml, src/lib.rs, CI workflows, README

### Documentation

- *(readme)* add c14n 1.1 spec row
- *(xmldsig)* tighten review follow-ups
- *(xmldsig)* tighten review follow-ups
- *(test)* add xmllint with-comments note to golden test module doc
- *(c14n)* document schemeless base behavior in resolve_uri
- *(xmldsig)* clarify NodeSet::subtree doc re attribute/namespace tracking
- *(c14n)* add UTF-8 requirement doc, remove stale file reference
- *(c14n)* clarify with_prefix_list is exclusive-mode only

### Fixed

- *(release)* publish without generated lockfile
- *(release)* address remaining review threads
- *(release)* tighten workflow housekeeping
- *(release)* align release automation with crates.io
- *(release)* harden release workflows
- *(xmldsig)* harden verifier API usage
- *(xmldsig)* prevalidate RSA key constraints
- *(xmldsig)* harden RSA key parsing
- *(xmldsig)* tighten parser invariants
- *(review)* tighten remaining review follow-ups
- *(review)* address PR feedback
- *(xmldsig)* tighten compat xpath child parsing
- *(lint)* replace map_or with is_none_or (clippy::unnecessary_map_or)
- *(test)* panic on I/O errors in fixture file counter
- *(test)* use char-safe truncation in golden test error messages
- *(xmldsig)* validate Transforms element and reject unexpected children
- *(c14n)* replace expect() with ? in parse_base for clippy compliance
- *(c14n)* validate scheme in parse_base, merge paths for schemeless bases
- *(c14n)* preserve query/fragment from reference during URI resolution
- *(c14n)* merge_paths returns reference unchanged for non-hierarchical base
- *(c14n)* preserve relative leading .. segments, update stale docs
- *(c14n)* correct RFC 3986 URI recomposition and edge cases
- *(c14n)* skip xml:* inheritance for Exclusive C14N per Exc-C14N §3
- *(c14n)* seed xml:base walk with included ancestor, filter empty values
- *(c14n)* correct RFC 3986 URI parsing, skip empty xml:base values
- *(c14n)* stop xml:* ancestor walk at nearest included ancestor
- *(xmldsig)* reject empty xpointer id, document local-name matching
- *(xmldsig)* safe xpointer quote parsing, same-element dedup guard
- *(xmldsig)* prevent duplicate ID re-insertion on 3+ occurrences
- *(xmldsig)* reject duplicate IDs, guard foreign nodes, reject empty fragment
- *(xmldsig)* harden URI dereference error handling and DoS safety
- *(c14n)* treat default ns as visibly utilized for unprefixed elements
- *(c14n)* use Result in doctests, fix has_in_scope_default_namespace doc
- *(c14n)* correct xmlns="" suppression for document subsets
- *(c14n)* use lexical prefixes from source XML instead of lookup_prefix()
- *(c14n)* clarify UTF-8 error, fix inclusive ns doc, document subset edge case
- *(c14n)* escape CR in PI/node content, reject C14N 1.1

### Performance

- *(c14n)* document clone() cost and deferred optimization path

### Refactored

- *(xmldsig)* mark signature uri accessor as must_use
- *(xmldsig)* mark all_valid as must_use
- *(xmldsig)* mark signature lookup as must_use
- *(xmldsig)* mark signing_allowed as must_use
- *(xmldsig)* use expect() for hardcoded C14N URI invariant
- *(xmldsig)* use #[expect] over #[allow] in test module, trim doc comment
- *(c14n)* use as_deref/as_ref for Option<String> borrowing
- *(c14n)* restrict xml:* inheritance to spec whitelist, remove expect()
- *(c14n)* use impl Fn for ns predicate instead of &dyn Fn
- *(c14n)* extract shared namespace-declaration pipeline into ns_common
- *(xmldsig)* derive doc from element in NodeSet::subtree, consolidate test helpers
- *(xmldsig)* remove unused UriDeref error variant
- *(c14n)* encapsulate C14nAlgorithm fields, remove dead code

### Testing

- *(xmldsig)* vendor donor RSA fixtures
- *(xmldsig)* update digest parser fixtures
- *(c14n)* add schemeless base URI resolution test
