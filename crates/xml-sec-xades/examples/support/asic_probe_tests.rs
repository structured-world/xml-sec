use std::path::Path;

use super::package::{Package, SIGNATURES};
use super::{CASES, Fixtures, account, outcome};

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
    assert_eq!(verdict["members"], serde_json::json!(["contract.txt"]));
}
