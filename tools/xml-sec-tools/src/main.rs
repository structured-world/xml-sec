//! Repository tooling: one subcommand per responsibility.

mod bench;
mod c_package;
mod capi;
mod check_features;
mod ci_blocks;
mod coverage;
mod dcc_schema;
mod documentation;
mod donor_fixtures;
mod fetch_standards;
mod fuzz_security;
mod hardening;
mod install_xmlsec1;
mod kernel_examples;
mod libxslt_fixtures;
mod oracle_revisions;
mod package;
mod pedantic_lints;
mod pkcs11;
mod publish_crate;
mod repo;
mod sdk_consumer;
mod security_corpus;
mod shared_pkix;
#[cfg(test)]
mod test_support;
mod wasm_smoke;
#[cfg(test)]
mod workflow_contracts;
mod xades;
mod xmlsec1_headers;
mod xslt_conformance;
mod xslt_consumer;
mod xslt_package;

use repo::Failure;
use std::process::ExitCode;

const USAGE: &str = "usage: xml-sec-tools COMMAND [ARGS...]
commands:
  bench-cli NEW_OUTPUT_DIR [SAMPLES] [--heap]
  bench-compare NEW_OUTPUT_DIR [SAMPLES] [--heap]
  bench-dashboard COMPARISON_DIR NEW_SITE_DIR
  bench-identity NAME=VALUE...
  bench-latency OUTPUT_DIR [SAMPLES] [EXTRA_FEATURES]
  bench-library COMPARISON_DIR SAMPLES
  bench-regression BASELINE_DIR CANDIDATE_DIR OUTPUT_DIR
  bench-xslt NEW_OUTPUT [SAMPLES]
  capi [--sanitize | --xmlsec1]
  check-features PROFILE [all|lint|test|doc]
  ci-blocks BLOCK
  dcc-schema [--update|--check]
  documentation [all|docs|readme [--write]]
  donor-fixtures [--xmlenc-corpora | PATH... | --cli [--check]]
  fetch-standards
  fuzz-security TARGET|asan [smoke|campaign|replay] [--cache-managed]
  hardening [all|dependencies|safety|coverage] [EVIDENCE_DIR]
  install-xmlsec1
  kernel-examples roxmltree|xmloxide ROOT SOURCE...
  libxslt-fixtures [--check]
  oracle-revisions release|main [libdigidocpp]
  package xmlsec1-rs|xml-sec|xml-sec-fips --prefix DIR [--destdir DIR] [--libdir DIR] [--profile NAME] [--check|--coexist]
  pedantic-lints TOOLCHAIN...
  pkcs11-tests MODULE [--workspace] ARGS...
  publish-crate PACKAGE
  release-package TAG
  release-title PULL_REQUEST_JSON
  sdk-consumer NEW_OUTPUT_DIR
  security-corpus check|report|import LIBXML2_SOURCE DATA_DIR LIBXSLT_SOURCE
  shared-pkix
  wasm-smoke
  xades asic|check|corpus|creation|dss|dss-catalogue|dss-corpus|binding|fixtures|levels|lifecycle|package ...
  xmlsec1-headers [--check]
  xslt-conformance [--cache-managed]
  xslt-consumer NEW_OUTPUT_DIR
  xslt-package NEW_OUTPUT_DIR";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result: Result<(), Failure> = match args.next().as_deref() {
        Some("bench-cli") => bench::cli::run(args),
        Some("bench-compare") => bench::compare::run(args),
        Some("bench-dashboard") => bench::dashboard::run(args),
        Some("bench-identity") => bench::identity::run(args),
        Some("bench-latency") => bench::latency::run(args),
        Some("bench-library") => bench::library::run(args),
        Some("bench-regression") => bench::regression::run(args),
        Some("bench-xslt") => bench::xslt::run(args),
        Some("capi") => capi::run(args),
        Some("check-features") => check_features::run(args),
        Some("ci-blocks") => ci_blocks::run(args).map_err(Failure::from),
        Some("dcc-schema") => dcc_schema::run(args),
        Some("documentation") => documentation::run(args),
        Some("donor-fixtures") => donor_fixtures::run(args),
        Some("fetch-standards") => fetch_standards::run(args),
        Some("fuzz-security") => fuzz_security::run(args),
        Some("hardening") => hardening::run(args),
        Some("install-xmlsec1") => install_xmlsec1::run(args),
        Some("kernel-examples") => kernel_examples::run(args).map_err(Failure::from),
        Some("libxslt-fixtures") => libxslt_fixtures::run(args),
        Some("oracle-revisions") => oracle_revisions::run(args),
        Some("package") => package::run(args),
        Some("pedantic-lints") => pedantic_lints::run(args),
        Some("pkcs11-tests") => pkcs11::run(args),
        Some("publish-crate") => publish_crate::run(args),
        Some("release-package") => publish_crate::release_package(args),
        Some("release-title") => publish_crate::release_title(args),
        Some("sdk-consumer") => sdk_consumer::run(args),
        Some("security-corpus") => security_corpus::run(args),
        Some("shared-pkix") => shared_pkix::run(args),
        Some("wasm-smoke") => wasm_smoke::run(args),
        Some("xades") => xades::run(args),
        Some("xmlsec1-headers") => xmlsec1_headers::run(args),
        Some("xslt-conformance") => xslt_conformance::run(args),
        Some("xslt-consumer") => xslt_consumer::run(args),
        Some("xslt-package") => xslt_package::run(args),
        _ => Err(Failure {
            code: 2,
            message: USAGE.into(),
        }),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            if !failure.message.is_empty() {
                eprintln!("{}", failure.message);
            }
            ExitCode::from(failure.code)
        }
    }
}
