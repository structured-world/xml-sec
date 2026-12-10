use std::ffi::OsString;

use super::{ReferenceUris, key_sources, local_path, read_local};
use crate::args::Invocation;
use xml_sec::policy::KeySourceKind;
use xml_sec::xmldsig::UriTypeSet;

/// The command line `xmlsec1 <arguments>`.
fn invocation(arguments: &[&str]) -> Invocation {
    Invocation::parse(
        std::iter::once("xmlsec1")
            .chain(arguments.iter().copied())
            .map(OsString::from),
    )
    .unwrap()
}

#[test]
fn reference_uri_classes_follow_libxmlsec1_names() {
    // `local` and `remote` are the one external class; only `local` and
    // `any` read an unmapped local file; an unknown name is refused, and an
    // absent option changes nothing.
    let parse = |list: &str| {
        ReferenceUris::from_invocation(&invocation(&[
            "verify",
            "--enabled-reference-uris",
            list,
            "in.xml",
        ]))
    };
    let same = parse("same-doc").unwrap().unwrap();
    assert_eq!(same.classes(), UriTypeSet::new(false, true, false));
    assert!(!same.reads_local());
    let remote = parse("empty,remote").unwrap().unwrap();
    assert_eq!(remote.classes(), UriTypeSet::new(true, false, true));
    assert!(!remote.reads_local());
    let local = parse("local").unwrap().unwrap();
    assert_eq!(local.classes(), UriTypeSet::new(false, false, true));
    assert!(local.reads_local());
    let any = parse("any").unwrap().unwrap();
    assert_eq!(any.classes(), UriTypeSet::ALL);
    assert!(any.reads_local());
    assert!(parse("everything").is_err());
    assert_eq!(
        ReferenceUris::from_invocation(&invocation(&["verify", "in.xml"])).unwrap(),
        None
    );
}

#[test]
fn key_data_names_select_key_sources() {
    // The listed key data and no other; a given key stays usable, a key type
    // name enables nothing of its own, an unknown name is refused.
    let sources = key_sources(&invocation(&[
        "verify",
        "--enabled-key-data",
        "x509,rsa",
        "in.xml",
    ]))
    .unwrap()
    .unwrap();
    assert!(sources.contains(KeySourceKind::X509Data));
    assert!(sources.contains(KeySourceKind::PresetKey));
    assert!(!sources.contains(KeySourceKind::KeyValue));
    assert!(!sources.contains(KeySourceKind::KeyName));
    assert!(
        key_sources(&invocation(&[
            "verify",
            "--enabled-key-data",
            "frobnicate",
            "in.xml"
        ]))
        .is_err()
    );
    assert_eq!(
        key_sources(&invocation(&["verify", "in.xml"])).unwrap(),
        None
    );
}

#[test]
fn local_keys_name_files_as_libxmlsec1_opens_them() {
    // A path without a scheme as it is; a file: URI by its path, decoded
    // once; another scheme or host names no local file.
    let path = |key: &str| local_path(key);
    assert_eq!(
        path("relationship/a%20b.xml").as_deref(),
        Some("relationship/a%20b.xml")
    );
    assert_eq!(
        path("file:///tmp/a%20b.xml").as_deref(),
        Some("/tmp/a b.xml")
    );
    assert_eq!(
        path("FILE://localhost/tmp/a.xml").as_deref(),
        Some("/tmp/a.xml")
    );
    assert_eq!(path("file:/tmp/a.xml").as_deref(), Some("/tmp/a.xml"));
    assert_eq!(path("file://host/tmp/a.xml"), None);
    assert_eq!(path("file:///tmp/a%2"), None);
    assert_eq!(path("https://example.org/a.xml"), None);
    assert_eq!(path("urn:payload"), None);
}

#[test]
fn a_local_file_is_read_up_to_one_past_the_limit() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("a b.xml");
    std::fs::write(&file, b"0123456789").unwrap();
    let key = format!("file://{}", file.to_str().unwrap().replace(' ', "%20"));
    assert_eq!(read_local(&key, 64).as_deref(), Some(&b"0123456789"[..]));
    // One octet past the limit, which the operation refuses.
    assert_eq!(read_local(&key, 4).map(|bytes| bytes.len()), Some(5));
    assert_eq!(read_local(&key.replace("a%20b", "missing"), 64), None);
    assert_eq!(read_local("https://example.org/a", 64), None);
}
