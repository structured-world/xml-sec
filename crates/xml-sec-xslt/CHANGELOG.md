# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.14.0](https://github.com/structured-world/xml-sec/compare/xml-sec-xslt-v0.13.0...xml-sec-xslt-v0.14.0) - 2027-01-02

### Added

- [**breaking**] adopt signature primitives 0.38 ([#663](https://github.com/structured-world/xml-sec/pull/663))
  - the structured-* types in the public API are those of release 0.38; a caller that passes them has to depend on that release.
- *(sdk)* check JWS with the CMS provider ([#659](https://github.com/structured-world/xml-sec/pull/659))

### Documentation

- replace wallet links with foundation funding ([#660](https://github.com/structured-world/xml-sec/pull/660))

## [0.13.0](https://github.com/structured-world/xml-sec/compare/xml-sec-xslt-v0.12.0...xml-sec-xslt-v0.13.0) - 2027-01-02

### Added

- *(sdk)* [**breaking**] validate signed documents with one call ([#651](https://github.com/structured-world/xml-sec/pull/651))
  - the public API of `xml-sec` and `xml-sec-xades` takes and returns the types of `structured-*` 0.37; an application that names those crates directly moves to the same version.
- *(xslt)* use the engine crate in the core ([#646](https://github.com/structured-world/xml-sec/pull/646))
- *(policy)* [**breaking**] separate OCSP hash permissions ([#657](https://github.com/structured-world/xml-sec/pull/657))
  - KeyTrustPolicy now controls OCSP identification through ocsp_cert_id_digests and ocsp_responder_by_key instead of verification digest_algorithms. Strict profiles accept responders named by key. Use the new fields or explicit digest denials to restrict OCSP identification.
- *(xades)* [**breaking**] judge newer methods and tokens beside broken ones ([#653](https://github.com/structured-world/xml-sec/pull/653))
  - SelectedSignatureMethod has the new field has_context, since one URI names Ed448 with and without a context.

### Fixed

- *(xades)* report every unread part ([#655](https://github.com/structured-world/xml-sec/pull/655))

## [0.12.0](https://github.com/structured-world/xml-sec/compare/xml-sec-xslt-v0.1.1...xml-sec-xslt-v0.12.0) - 2026-12-30

### Added

- *(xslt)* package the engine on its own ([#638](https://github.com/structured-world/xml-sec/pull/638))
- *(xmlsec1)* [**breaking**] stylesheet resources through the caller's callbacks ([#591](https://github.com/structured-world/xml-sec/pull/591))
- *(ledger)* classify every item from what the implementation does ([#548](https://github.com/structured-world/xml-sec/pull/548))
- build the oracles from their newest release and follow libxmlsec1 to 1f65a530 ([#541](https://github.com/structured-world/xml-sec/pull/541))
- *(xmlsec1)* [**breaking**] ML-KEM key transport and HMAC signatures in the C library ([#496](https://github.com/structured-world/xml-sec/pull/496))
- *(xmldsig)* [**breaking**] execute the XSLT transform ([#254](https://github.com/structured-world/xml-sec/pull/254))
- *(dsig)* fund scoped reference queries ([#235](https://github.com/structured-world/xml-sec/pull/235))
- *(xslt)* enforce resolver grants ([#195](https://github.com/structured-world/xml-sec/pull/195))
- add policy-gated legacy algorithms ([#183](https://github.com/structured-world/xml-sec/pull/183))
- *(keys)* add caller-owned key inventory ([#170](https://github.com/structured-world/xml-sec/pull/170))
- *(xslt)* implement standalone XSLT engine
- *(xmlsec1)* [**breaking**] follow master's klass registries ([#644](https://github.com/structured-world/xml-sec/pull/644))
- *(xmlsec1)* [**breaking**] follow libxmlsec1 master ([#637](https://github.com/structured-world/xml-sec/pull/637))
- *(xmlenc)* [**breaking**] encrypt and decrypt while reading ([#634](https://github.com/structured-world/xml-sec/pull/634))
- *(xmlsec1)* follow libxmlsec1 1.3.14 and the 1.4 API ([#633](https://github.com/structured-world/xml-sec/pull/633))
- *(xmldsig)* [**breaking**] sign and verify while reading ([#621](https://github.com/structured-world/xml-sec/pull/621))

### Fixed

- *(xslt)* skip unused function registry setup ([#288](https://github.com/structured-world/xml-sec/pull/288))

### Performance

- *(xslt)* evaluate XPath without rebuilding its context per call ([#374](https://github.com/structured-world/xml-sec/pull/374))
- *(xslt)* node paths without a sibling scan inside XPath functions ([#372](https://github.com/structured-world/xml-sec/pull/372))
- *(xslt)* run a 16384-item transform within default limits ([#366](https://github.com/structured-world/xml-sec/pull/366))
- *(xslt)* resolve per-call static work once ([#297](https://github.com/structured-world/xml-sec/pull/297))
- *(xslt)* add phase and reuse measurements ([#260](https://github.com/structured-world/xml-sec/pull/260))

### Refactored

- *(xslt)* qualify compiler and runtime ([#293](https://github.com/structured-world/xml-sec/pull/293))
