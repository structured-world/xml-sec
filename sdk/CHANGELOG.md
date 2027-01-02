# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/structured-world/xml-sec/releases/tag/structured-signature-v0.1.0) - 2027-01-02

### Added

- *(xades)* [**breaking**] judge newer methods and tokens beside broken ones ([#653](https://github.com/structured-world/xml-sec/pull/653))
  - SelectedSignatureMethod has the new field has_context, since one URI names Ed448 with and without a context.
- *(sdk)* [**breaking**] validate signed documents with one call ([#651](https://github.com/structured-world/xml-sec/pull/651))
  - the public API of `xml-sec` and `xml-sec-xades` takes and returns the types of `structured-*` 0.37; an application that names those crates directly moves to the same version.

### Fixed

- *(xades)* report every unread part ([#655](https://github.com/structured-world/xml-sec/pull/655))
