use std::ffi::OsString;

use super::{ReferenceUris, fetch_with_budget, key_sources, local_path, read_local};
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
    // `local` and `remote` are the policy's two external locations; only
    // `local` and `any` read an unmapped local file; an unknown name is
    // refused, and an absent option changes nothing.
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
    assert_eq!(
        remote.classes(),
        UriTypeSet::new(true, false, false).with_external_locations(false, true)
    );
    assert!(!remote.reads_local());
    let local = parse("local").unwrap().unwrap();
    assert_eq!(
        local.classes(),
        UriTypeSet::new(false, false, false).with_external_locations(true, false)
    );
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
    // name admits only its KeyValue child kind, an unknown name is refused.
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
    // `key-value,rsa` reads an RSAKeyValue and passes over an ECKeyValue, as
    // libxmlsec1 reads a KeyValue child only through its enabled key data.
    let sources = key_sources(&invocation(&[
        "verify",
        "--enabled-key-data",
        "key-value,rsa",
        "in.xml",
    ]))
    .unwrap()
    .unwrap();
    assert!(sources.contains(KeySourceKind::KeyValue));
    assert!(sources.contains(KeySourceKind::RsaKeyValue));
    assert!(!sources.contains(KeySourceKind::EcKeyValue));
    assert!(!sources.contains(KeySourceKind::DsaKeyValue));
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
    // An escape is `%` and two hexadecimal digits (RFC 3986 section 2.1):
    // `%+A` is malformed, though a sign-accepting parse would read it.
    assert_eq!(path("file:///tmp/a%+Ab"), None);
    assert_eq!(path("file:///tmp/a%0Ab").as_deref(), Some("/tmp/a\nb"));
    assert_eq!(path("https://example.org/a.xml"), None);
    assert_eq!(path("urn:payload"), None);
    // RFC 8089 appendix E.2: a drive letter after the authority is a Windows
    // drive path there and an ordinary absolute path elsewhere.
    let drive = if cfg!(windows) {
        "C:/a.xml"
    } else {
        "/C:/a.xml"
    };
    assert_eq!(path("file:///C:/a.xml").as_deref(), Some(drive));
    // Opened as written, escaped separators in a plain path are a file name,
    // not the start of a UNC path, on every platform.
    assert_eq!(
        path("%5C%5Creport.xml").as_deref(),
        Some("%5C%5Creport.xml")
    );
}

/// The `file:` URI of `path` (RFC 8089), with a Windows drive path written
/// as `file:///C:/...` and spaces escaped.
fn file_uri(path: &std::path::Path) -> String {
    let text = path
        .to_str()
        .unwrap()
        .replace('\\', "/")
        .replace(' ', "%20");
    if text.starts_with('/') {
        format!("file://{text}")
    } else {
        format!("file:///{text}")
    }
}

#[test]
fn a_local_file_is_read_up_to_one_past_the_limit() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("a b.xml");
    std::fs::write(&file, b"0123456789").unwrap();
    let key = file_uri(&file);
    let read = |key: &str, most: usize| read_local(key, most, most);
    assert_eq!(read(&key, 64).as_deref(), Ok(&b"0123456789"[..]));
    // One octet past the limit, which the operation refuses.
    assert_eq!(read(&key, 4).map(|bytes| bytes.len()), Ok(5));
    // The buffer holds no more capacity than those octets, so charging the
    // octets read charges what was allocated.
    assert!(read(&key, 4).is_ok_and(|bytes| bytes.capacity() <= 5));
    assert!(read(&key, 64).is_ok_and(|bytes| bytes.capacity() <= 11));
    // Nothing opened, nothing transferred.
    assert_eq!(read(&key.replace("a%20b", "missing"), 64), Err(0));
    assert_eq!(read("https://example.org/a", 64), Err(0));
}

/// A file that gives more than its metadata said (here a FIFO, which reports
/// no size) makes the buffer grow, and during each growth the old and the new
/// allocation are both live: their sum is held to the room the caller has, so
/// 40 000 octets that fit the 50 000 left are still refused once doubling
/// would hold 32 768 and 50 001 at once. A regular file of the same size is
/// sized once from its metadata and never grows.
#[cfg(unix)]
#[test]
fn growing_a_local_buffer_holds_both_allocations_to_the_room() {
    let directory = tempfile::tempdir().unwrap();
    let pipe = directory.path().join("part.pipe");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap();
    assert!(made.success());
    let writer = {
        let pipe = pipe.clone();
        std::thread::spawn(move || {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().write(true).open(pipe).unwrap();
            // The reader may stop early and close its end; a broken pipe is
            // then the expected end of this writer.
            match file.write_all(&vec![b'a'; 40_000]) {
                Ok(()) | Err(_) => {}
            }
        })
    };
    let key = pipe.to_str().unwrap().to_owned();
    // The refused read reports the octets it had taken from the pipe.
    assert!(matches!(
        read_local(&key, 50_000, 50_000),
        Err(transferred) if transferred > 0 && transferred <= 40_000
    ));
    writer.join().unwrap();

    let file = directory.path().join("part.xml");
    std::fs::write(&file, vec![b'a'; 40_000]).unwrap();
    assert_eq!(
        read_local(file.to_str().unwrap(), 50_000, 50_000).map(|bytes| bytes.len()),
        Ok(40_000)
    );
}

#[test]
fn local_files_share_the_external_material_budget() {
    // Each local file is charged to what the keys, certificates and mapped
    // files left of the shared budget; one past it is unavailable, however
    // much the operation itself could still take. The lazy set keeps its own
    // copy of a mapped file beside the map, so that copy is charged too.
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("part.xml");
    std::fs::write(&file, b"0123456789").unwrap();
    let key = file_uri(&file);
    let mapped = std::collections::BTreeMap::from([("urn:m".to_owned(), b"mapped".to_vec())]);
    let left = std::cell::Cell::new(15);
    let fetch = |key: &str| fetch_with_budget((&mapped, &left, None), key, 1 << 20);
    assert_eq!(fetch(&key).map(|b| b.len()), Ok(10));
    assert_eq!(left.get(), 5);
    // The read stops one octet past the five left, and reports those six
    // octets for the core to charge; they moved, so the remainder is spent.
    assert_eq!(fetch(&key), Err(6));
    assert_eq!(left.get(), 0);
    // Six mapped octets do not fit in what is left; nothing was moved.
    assert_eq!(fetch("urn:m"), Err(0));
    assert_eq!(left.get(), 0);
    left.set(8);
    assert_eq!(fetch("urn:m").as_deref(), Ok(&b"mapped"[..]));
    assert_eq!(left.get(), 2);
}

#[test]
fn a_local_file_past_the_operation_limit_is_not_charged() {
    // The one-octet probe past the operation's own limit is passed on so the
    // core refuses it with its typed size error, but the core keeps nothing,
    // so the shared budget is not charged for it, however often it is asked.
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("part.xml");
    std::fs::write(&file, b"0123456789").unwrap();
    let key = file_uri(&file);
    let mapped = std::collections::BTreeMap::new();
    let left = std::cell::Cell::new(1 << 20);
    for _ in 0..2 {
        assert_eq!(
            fetch_with_budget((&mapped, &left, None), &key, 4).map(|b| b.len()),
            Ok(5)
        );
        assert_eq!(left.get(), 1 << 20);
    }
}

#[test]
fn a_local_file_is_held_to_the_uri_read_limit() {
    // --uri-read-bytes-limit 5 lets one URI give four octets: a ten-octet
    // local file is unavailable, as a mapped one is left out, even though
    // the budget and the operation's limit would take it. The read stops one
    // octet past the four and reports those five octets, which the core
    // charges to the operation and the command to its own remainder, so a
    // later Reference cannot use them.
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("part.xml");
    std::fs::write(&file, b"0123456789").unwrap();
    let key = file_uri(&file);
    let mapped = std::collections::BTreeMap::new();
    let left = std::cell::Cell::new(1 << 20);
    assert_eq!(
        fetch_with_budget((&mapped, &left, Some(4)), &key, 1 << 20),
        Err(5)
    );
    assert_eq!(left.get(), (1 << 20) - 5);
    assert_eq!(
        fetch_with_budget((&mapped, &left, Some(10)), &key, 1 << 20).map(|b| b.len()),
        Ok(10)
    );
}

#[test]
fn a_failed_verification_read_spends_the_commands_remainder() {
    // Ten octets are left and one URI may give six: a seven-octet file is
    // refused after its read moved seven octets, which leaves three, so a
    // five-octet file no longer fits.
    let directory = tempfile::tempdir().unwrap();
    let long = directory.path().join("long.xml");
    std::fs::write(&long, b"0123456").unwrap();
    let short = directory.path().join("short.xml");
    std::fs::write(&short, b"01234").unwrap();
    let mapped = std::collections::BTreeMap::new();
    let left = std::cell::Cell::new(10);
    assert_eq!(
        fetch_with_budget((&mapped, &left, Some(6)), &file_uri(&long), 1 << 20),
        Err(7)
    );
    assert_eq!(left.get(), 3);
    assert!(
        fetch_with_budget((&mapped, &left, Some(6)), &file_uri(&short), 1 << 20).is_err(),
        "the command's remainder no longer holds the file"
    );
}

#[test]
fn local_and_remote_classes_admit_their_own_resources() {
    // libxmlsec1 keeps the two apart: `remote` does not admit a local path
    // (mapped or not), `local` does not admit an https URI.
    let parse = |list: &str| {
        ReferenceUris::from_invocation(&invocation(&[
            "verify",
            "--enabled-reference-uris",
            list,
            "in.xml",
        ]))
        .unwrap()
        .unwrap()
    };
    let remote = parse("remote").classes();
    assert!(!remote.allows("part.bin"));
    assert!(!remote.allows("file:///tmp/part.bin"));
    assert!(remote.allows("https://example.org/part.bin"));
    let local = parse("local").classes();
    assert!(local.allows("part.bin"));
    assert!(!local.allows("https://example.org/part.bin"));
    let any = parse("any").classes();
    assert!(any.allows("part.bin") && any.allows("https://example.org/part.bin"));
}

#[test]
fn a_mapped_uri_is_never_read_from_disk() {
    // `part.bin` is named by --url-map; even when its mapped file is left out
    // for its size, the Reference is not satisfied from ./part.bin instead.
    // An unmapped local Reference is still listed.
    let reference = |uri: &str| {
        format!(
            concat!(
                r#"<Reference URI="{uri}"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue>AAAA</DigestValue></Reference>"#
            ),
            uri = uri
        )
    };
    let xml = format!(
        concat!(
            r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
            "{}{}</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature>"
        ),
        reference("part.bin"),
        reference("other.bin")
    );
    let document = xml_sec::XmlDocument::parse(&xml).unwrap();
    let request = invocation(&[
        "verify",
        "--enabled-reference-uris",
        "local",
        "--url-map:part.bin",
        "large.bin",
        "--uri-read-bytes-limit",
        "5",
        "in.xml",
    ]);
    let uris = ReferenceUris::from_invocation(&request).unwrap();
    let mut policy = xml_sec::policy::VerificationPolicy::default();
    policy.uris.references = uris.unwrap().classes();
    let context = xml_sec::xmldsig::VerifyContext::new().policy(policy);
    let keys = super::local_reference_keys((uris, &request), &context, &document).unwrap();
    assert_eq!(keys, ["other.bin"]);
}

#[test]
fn a_signing_read_left_out_for_the_uri_limit_stays_charged() {
    // The read of a file past --uri-read-bytes-limit transferred one octet
    // past the limit before it was left out; those octets are charged, as a
    // verification's read of it is, so later reads see what is left.
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("part.bin");
    std::fs::write(&file, b"0123456789").unwrap();
    let key = file_uri(&file);
    let template = format!(
        concat!(
            r#"<root><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
            r#"<Reference URI="{key}"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
            r#"<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature></root>"#
        ),
        key = key
    );
    let document = xml_sec::XmlDocument::parse(template).unwrap();
    let mut policy = xml_sec::policy::SigningPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    let resources = policy.resources.clone();
    let listing = xml_sec::xmldsig::SignContext::without_key().policy(policy);
    let request = invocation(&["sign", "in.xml"]);
    let mut mapped = std::collections::BTreeMap::new();
    let mut budget = super::super::ExternalMaterialBudget::new(1 << 20);
    super::add_signing_local_resources(
        (listing, &request),
        &document,
        (&resources, Some(4)),
        (&mut mapped, &mut budget),
    )
    .unwrap();
    assert!(mapped.is_empty(), "the file is left out");
    assert_eq!(budget.remaining(), (1 << 20) - 5);
}

#[test]
fn a_local_file_two_references_name_is_read_and_charged_once() {
    // The signing listing names the file once per Reference; it is read and
    // charged once, as an explicit --url-map would be.
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("part.bin");
    std::fs::write(&file, b"0123456789").unwrap();
    let key = file_uri(&file);
    let reference = format!(
        concat!(
            r#"<Reference URI="{key}"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
            r#"<DigestValue/></Reference>"#
        ),
        key = key
    );
    let template = format!(
        concat!(
            r#"<root><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
            "{r}{r}</SignedInfo><SignatureValue/></Signature></root>"
        ),
        r = reference
    );
    let document = xml_sec::XmlDocument::parse(template).unwrap();
    let mut policy = xml_sec::policy::SigningPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    let resources = policy.resources.clone();
    let listing = xml_sec::xmldsig::SignContext::without_key().policy(policy);
    let request = invocation(&["sign", "in.xml"]);
    let mut mapped = std::collections::BTreeMap::new();
    let mut budget = super::super::ExternalMaterialBudget::new(1 << 20);
    super::add_signing_local_resources(
        (listing, &request),
        &document,
        (&resources, None),
        (&mut mapped, &mut budget),
    )
    .unwrap();
    assert_eq!(mapped.len(), 1);
    assert_eq!(budget.remaining(), (1 << 20) - 10);
}
