use std::path::Path;

use super::package::{Package, SIGNATURES};
use super::{CASES, Fixtures, account, outcome, sha256};

fn fixtures() -> Fixtures {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/creation");
    Fixtures::read(&directory).expect("the creation fixtures read")
}

#[test]
fn bytes_that_are_no_container_are_reported_as_an_error() {
    // `verify` reads files another tool wrote: a broken one is its finding,
    // not a crash of the probe.
    let broken = Package(b"PK\x05\x06 not a package".to_vec());
    let error = outcome(&fixtures(), &broken).expect_err("no container");
    assert!(error.contains("container"), "{error}");
}

#[test]
fn a_verdict_names_the_bytes_it_is_about() {
    // Another tool's report of the container is compared with this one: only
    // the digest shows that both read the same bytes.
    let fixtures = fixtures();
    let simple = fixtures.container(&CASES[0]).expect("a signed container");
    let extended = fixtures.container(&CASES[1]).expect("another container");
    let verdict = outcome(&fixtures, &simple).expect("a verdict");
    assert_eq!(verdict["sha256"], sha256(&simple.0));
    assert_ne!(verdict["sha256"], sha256(&extended.0));
    // FIPS 180-4, the example of an empty message.
    assert_eq!(
        sha256(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn the_files_read_never_include_a_signature_file() {
    // An unreadable signatures.xml is asked for before the probe turns to
    // signatures0.xml; neither is a file the signature asked for.
    let fixtures = fixtures();
    let signed = fixtures.container(&CASES[0]).expect("a signed container");
    let xml = signed
        .open(&account(), |members| members.fetch(SIGNATURES, usize::MAX))
        .expect("the signature file reads");
    let mut package = Package::new(&[
        ("contract.txt", b"One file\n"),
        (SIGNATURES, b"unreadable"),
        ("META-INF/signatures0.xml", &xml),
    ]);
    package.damage(b"unreadable", b"UNREADABLE");
    let verdict = outcome(&fixtures, &package).expect("signatures0.xml is read");
    assert_eq!(verdict["status"], "valid");
    // The file is named with the digest of the bytes the signature was given.
    assert_eq!(
        verdict["members"],
        serde_json::json!({ "contract.txt": sha256(b"One file\n") })
    );
}
