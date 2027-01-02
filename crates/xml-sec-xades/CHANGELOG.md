# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.14.0](https://github.com/structured-world/xml-sec/compare/xml-sec-xades-v0.13.0...xml-sec-xades-v0.14.0) - 2027-01-02

### Added

- [**breaking**] adopt signature primitives 0.38 ([#663](https://github.com/structured-world/xml-sec/pull/663))
  - the structured-* types in the public API are those of release 0.38; a caller that passes them has to depend on that release.

## [0.13.0](https://github.com/structured-world/xml-sec/compare/xml-sec-xades-v0.12.0...xml-sec-xades-v0.13.0) - 2027-01-02

### Added

- *(policy)* [**breaking**] separate OCSP hash permissions ([#657](https://github.com/structured-world/xml-sec/pull/657))
  - KeyTrustPolicy now controls OCSP identification through ocsp_cert_id_digests and ocsp_responder_by_key instead of verification digest_algorithms. Strict profiles accept responders named by key. Use the new fields or explicit digest denials to restrict OCSP identification.
- *(xades)* [**breaking**] judge newer methods and tokens beside broken ones ([#653](https://github.com/structured-world/xml-sec/pull/653))
  - SelectedSignatureMethod has the new field has_context, since one URI names Ed448 with and without a context.
- *(sdk)* [**breaking**] validate signed documents with one call ([#651](https://github.com/structured-world/xml-sec/pull/651))
  - the public API of `xml-sec` and `xml-sec-xades` takes and returns the types of `structured-*` 0.37; an application that names those crates directly moves to the same version.

### Fixed

- *(xades)* report every unread part ([#655](https://github.com/structured-world/xml-sec/pull/655))

## [0.12.0](https://github.com/structured-world/xml-sec/compare/xml-sec-xades-v0.11.0...xml-sec-xades-v0.12.0) - 2026-12-30

### Added

- *(xmldsig)* [**breaking**] sign and verify while reading ([#621](https://github.com/structured-world/xml-sec/pull/621))

## [0.11.0](https://github.com/structured-world/xml-sec/compare/xml-sec-xades-v0.1.0...xml-sec-xades-v0.11.0) - 2026-12-26

### Added

- *(xades)* sign and verify the files of ASiC containers ([#602](https://github.com/structured-world/xml-sec/pull/602))
- *(xades)* [**breaking**] read the trusted-list profile from the verified session ([#598](https://github.com/structured-world/xml-sec/pull/598))
- *(integer)* [**breaking**] move big-number arithmetic into the core and define the bn.h and Win32 APIs ([#549](https://github.com/structured-world/xml-sec/pull/549))
- *(xmlsec1)* [**breaking**] custom transform klasses inside core operations ([#528](https://github.com/structured-world/xml-sec/pull/528))
- *(xades)* [**breaking**] second archive timestamp over a pre-EN XAdES-A ([#526](https://github.com/structured-world/xml-sec/pull/526))
- *(xades)* [**breaking**] TS 101 903 levels, historical vocabularies and evidence records ([#523](https://github.com/structured-world/xml-sec/pull/523))
- *(xades)* [**breaking**] Manifest entries with transforms and supplied Manifests ([#525](https://github.com/structured-world/xml-sec/pull/525))
- *(xades)* [**breaking**] compare signature creation with EU DSS per test class ([#520](https://github.com/structured-world/xml-sec/pull/520))
- *(key-manager)* [**breaking**] import keys and edit trees on the shared primitives ([#463](https://github.com/structured-world/xml-sec/pull/463))
- *(xmldsig)* [**breaking**] verify through the caller's provider alone ([#445](https://github.com/structured-world/xml-sec/pull/445))
- *(xades)* [**breaking**] create RenewedDigestsV2 before an archive timestamp ([#424](https://github.com/structured-world/xml-sec/pull/424))
- *(xades)* add and renew archive timestamps for B-LTA ([#422](https://github.com/structured-world/xml-sec/pull/422))
- *(xades)* add validation data to reach B-LT ([#420](https://github.com/structured-world/xml-sec/pull/420))
- *(xades)* augment B-B signatures to B-T ([#416](https://github.com/structured-world/xml-sec/pull/416))
- *(xades)* create B-B signatures and countersignatures ([#412](https://github.com/structured-world/xml-sec/pull/412))
- *(provider)* [**breaking**] admit digest state and type its refusals ([#364](https://github.com/structured-world/xml-sec/pull/364))
- *(xades)* validate B-T, B-LT and B-LTA ([#351](https://github.com/structured-world/xml-sec/pull/351))
- [**breaking**] build XMLDSig verification without std ([#331](https://github.com/structured-world/xml-sec/pull/331))
- *(xmldsig)* [**breaking**] execute the XSLT transform ([#254](https://github.com/structured-world/xml-sec/pull/254))
- *(xades)* add XAdES B-B adapter crate ([#245](https://github.com/structured-world/xml-sec/pull/245))

### Fixed

- *(document)* carry node identities across committed mutations ([#418](https://github.com/structured-world/xml-sec/pull/418))

### Refactored

- *(key-manager)* [**breaking**] read PKCS#12 with the shared reader ([#323](https://github.com/structured-world/xml-sec/pull/323))
- *(security)* [**breaking**] qualify orchestration lint ([#294](https://github.com/structured-world/xml-sec/pull/294))
- *(xml)* [**breaking**] qualify kernels and group ci ([#289](https://github.com/structured-world/xml-sec/pull/289))
- *(pkix)* [**breaking**] use shared spki framing ([#283](https://github.com/structured-world/xml-sec/pull/283))
