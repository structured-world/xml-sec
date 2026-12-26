//! Files of an `ASiC` container signed and verified as detached data: the
//! application reads the ZIP and supplies member bytes, the library resolves
//! no name and reads no file (ETSI EN 319 162-1 V1.1.1).

#![cfg(feature = "produce")]

#[path = "support/asic.rs"]
mod package;

use std::collections::BTreeMap;
use std::sync::Arc;

use package::{Members, Package, SIGNATURES};
use structured_asn1::memory::{Memory, MemoryAccount};
use xml_sec::XmlDocument;
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::{Instant, PolicyViolation, SigningPolicy, VerificationPolicy};
use xml_sec::xmldsig::uri::LazyExternalResources;
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, DsigError, DsigStatus, FailureReason, HmacSigningKey,
    HmacVerificationKey, KeyResolverConfig, ReferenceBuilder, RsaSigningKey, SignContext,
    SignatureAlgorithm, SignatureBuilder, UriTypeSet, VerificationRequest, VerifyContext,
    VerifyResult, with_verified_request,
};
use xml_sec_xades::properties::Properties;
use xml_sec_xades::{
    Assessment, DataObject, Outcome, Placement, Prefixes, Request, Signer, create, validate_basic,
};

const ROOT: &[u8] = include_bytes!("fixtures/creation/root.der");
const INTERMEDIATE: &[u8] = include_bytes!("fixtures/creation/intermediate.der");
const SIGNER: &[u8] = include_bytes!("fixtures/creation/signer.der");
const KEY: &str = include_str!("fixtures/creation/signer.key");
const SECRET: [u8; 32] = [0x5a; 32];
/// The root element of a container's signature file (EN 319 162-1 A.5).
const FILE: &str = "<asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\"></asic:XAdESSignatures>";

fn account() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 24, 1 << 30)))
}

fn c14n() -> C14nAlgorithm {
    C14nAlgorithm::new(C14nMode::Exclusive1_0, false)
}

/// The application's permission: files of the package are local external
/// data; remote locations stay refused.
fn package_files() -> UriTypeSet {
    UriTypeSet::SAME_DOCUMENT.with_external_locations(true, false)
}

/// `file` with the `XAdES` signature `sig` over the members `uris` name.
fn signed_file(members: &Members<'_>, uris: &[&str]) -> String {
    let key = RsaSigningKey::from_pkcs8_pem(KEY).expect("fixture key parses");
    let mut policy = SigningPolicy::default();
    policy.uris.references = package_files();
    let resolver = resolver();
    let context = VerifyContext::new()
        .policy(chain_policy())
        .key_resolver(&resolver);
    let resources = members.resources(uris.iter().copied());
    let request = VerificationRequest {
        external_resources: Some(&resources),
        ..VerificationRequest::default()
    };
    let mut document = XmlDocument::parse(FILE).expect("the signature file parses");
    create(
        &mut document,
        &Signer {
            key: &key,
            provider: xml_sec::provider::default_provider(),
            policy: &policy,
            chain: &[SIGNER, INTERMEDIATE],
            method: SignatureAlgorithm::RsaSha256,
            digest: DigestAlgorithm::Sha256,
            canonicalization: c14n(),
            prefixes: Prefixes::default(),
        },
        Request {
            id: "sig",
            signing_time: "2026-10-18T12:00:00Z",
            objects: uris
                .iter()
                .map(|uri| DataObject::Detached {
                    uri,
                    mime_type: "application/octet-stream",
                })
                .collect(),
            placement: Placement::DocumentEnd,
            resources: Some(&resources),
            id_attributes: &[],
            properties: Properties::default(),
        },
        &Assessment {
            context: &context,
            request: &request,
            certificates: &[ROOT],
        },
        &account(),
    )
    .expect("the container's files sign");
    document.as_xml().to_owned()
}

fn resolver() -> DefaultKeyResolver {
    DefaultKeyResolver::new(KeyResolverConfig {
        trusted_certs: vec![ROOT.to_vec()],
        ..KeyResolverConfig::default()
    })
}

fn chain_policy() -> VerificationPolicy {
    let mut policy = VerificationPolicy::default();
    policy.key_trust.verify_x509_chains = true;
    // Inside every fixture certificate's validity.
    policy.key_trust.verification_time = Instant::new(500_000 * 3600, 0);
    policy.uris.references = package_files();
    policy
}

/// What a complete validation of the signature file established.
struct Validated {
    accepted: bool,
    basic: bool,
    references: Vec<(String, DsigStatus)>,
}

/// Verify and assess the package's signature file, its members read on demand.
fn validate(members: &Members<'_>, work: &Memory) -> Validated {
    let file = members
        .fetch(SIGNATURES, usize::MAX)
        .expect("a signature file");
    let document = XmlDocument::parse(String::from_utf8(file).expect("UTF-8")).expect("XML");
    let resolver = resolver();
    let listing = VerifyContext::new().policy(chain_policy());
    let keys = listing
        .reference_resource_keys(&document)
        .expect("one signature");
    let fetch = |key: &str, most: usize| members.fetch(key, most);
    let resources = LazyExternalResources::new(keys, &fetch);
    let context = VerifyContext::new()
        .policy(chain_policy())
        .key_resolver(&resolver)
        .lazy_external_resources(&resources);
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        work,
        |session| {
            let accepted = session.evidence().accepted(&document)?;
            let references = session.evidence().signatures()[0]
                .result()
                .as_ref()
                .expect("a processed signature")
                .signed_info_references
                .iter()
                .map(|reference| (reference.uri.clone(), reference.status))
                .collect();
            let signature = session
                .view()
                .node_for_id("sig", &[])
                .expect("the signature has its ID");
            // B-B is stated only for a core-valid signature.
            let basic = accepted
                && matches!(
                    validate_basic(&session, signature, &[ROOT], |report| {
                        report.all_root_requirements_met()
                    }),
                    Ok(Outcome::Assessed(true))
                );
            Ok(Validated {
                accepted,
                basic,
                references,
            })
        },
    )
    .expect("the signature file is processed")
}

/// `root` with an HMAC signature over `references`, each a URI as written,
/// signed over the bytes the signer claims under its key.
fn claimed(root: &str, references: &[&str], claims: &[(&str, &[u8])]) -> String {
    let resources: BTreeMap<String, Vec<u8>> = claims
        .iter()
        .map(|(key, bytes)| ((*key).to_owned(), bytes.to_vec()))
        .collect();
    let mut policy = SigningPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    let builder = references.iter().fold(
        SignatureBuilder::new(c14n(), SignatureAlgorithm::HmacSha256),
        |builder, uri| {
            builder.add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri(*uri))
        },
    );
    SignContext::new(&HmacSigningKey::new(SECRET.to_vec()).expect("a key"))
        .policy(policy)
        .external_resources(&resources)
        .sign_with_builder(root, &builder)
        .unwrap_or_else(|error| panic!("{references:?}: {error}"))
        .output
}

/// Verify the HMAC signature of `xml` over the package's members under
/// `references`, the URI classes the application permits.
fn verify(
    members: &Members<'_>,
    xml: &str,
    references: UriTypeSet,
) -> Result<VerifyResult, DsigError> {
    let document = XmlDocument::parse(xml).expect("the signature file parses");
    let key = HmacVerificationKey::new(SECRET.to_vec()).expect("a key");
    let mut policy = VerificationPolicy::default();
    policy.uris.references = references;
    let context = VerifyContext::new().policy(policy).key(&key);
    let keys = context.reference_resource_keys(&document)?;
    let fetch = |key: &str, most: usize| members.fetch(key, most);
    let resources = LazyExternalResources::new(keys, &fetch);
    context.lazy_external_resources(&resources).verify(xml)
}

fn unavailable(ref_index: usize) -> DsigStatus {
    DsigStatus::Invalid(FailureReason::ReferenceUnavailable { ref_index })
}

fn mismatch(ref_index: usize) -> DsigStatus {
    DsigStatus::Invalid(FailureReason::ReferenceDigestMismatch { ref_index })
}

#[test]
fn simple_and_extended_containers_sign_and_validate_to_basic() {
    // ASiC-S signs its one data object, ASiC-E each file; the signature's own
    // SignedProperties stay a same-document Reference beside them. Every
    // member is read once, in Reference order, and only by the application.
    let simple: &[(&str, &[u8])] = &[
        ("mimetype", b"application/vnd.etsi.asic-s+zip"),
        ("contract.pdf", b"%PDF one"),
    ];
    let extended: &[(&str, &[u8])] = &[
        ("mimetype", b"application/vnd.etsi.asic-e+zip"),
        ("contract.pdf", b"%PDF one"),
        ("annex/table.csv", b"a;b\n"),
        ("empty.bin", b""),
    ];
    for (files, uris) in [
        (simple, &["contract.pdf"][..]),
        (
            extended,
            &["contract.pdf", "annex/table.csv", "empty.bin"][..],
        ),
    ] {
        let work = account();
        let file = Package::new(files).open(&work, |members| signed_file(members, uris));
        let mut signed = files.to_vec();
        signed.push((SIGNATURES, file.as_bytes()));
        Package::new(&signed).open(&work, |members| {
            let validated = validate(members, &work);
            assert!(validated.accepted, "{uris:?}");
            assert!(validated.basic, "{uris:?}: B-B");
            let mut expected: Vec<_> = uris
                .iter()
                .map(|uri| ((*uri).to_owned(), DsigStatus::Valid))
                .collect();
            expected.push(("#sig-signed-properties".to_owned(), DsigStatus::Valid));
            assert_eq!(validated.references, expected);
            let mut read = vec![SIGNATURES];
            read.extend_from_slice(uris);
            assert_eq!(members.read(), read);
        });

        // One changed file fails its own Reference and no other.
        let last = signed.len() - 2;
        signed[last].1 = b"changed";
        Package::new(&signed).open(&work, |members| {
            let validated = validate(members, &work);
            assert!(!validated.accepted, "{uris:?}");
            let failed: Vec<_> = validated
                .references
                .iter()
                .filter(|(_, status)| *status != DsigStatus::Valid)
                .collect();
            let index = uris.len() - 1;
            assert_eq!(failed, [&(uris[index].to_owned(), mismatch(index))]);
        });
    }
}

#[test]
fn a_reference_names_the_member_its_uri_decodes_to_once() {
    // RFC 3986 §2.4: an escape is decoded once, so `%2520` names the member
    // called `%20`, never the one with a space. The key keeps the
    // escapes as written; only the application turns it into a ZIP name.
    let files: &[(&str, &[u8])] = &[
        ("test file.txt", b"space"),
        ("test%20file.txt", b"literal escape"),
        ("öäüõ.txt", b"umlauts"),
        ("0123456789~#%&()=`@{[]}'.txt", b"punctuation"),
        ("a+b.txt", b"plus"),
        ("dir/file.txt", b"nested"),
    ];
    let cases: &[(&str, &str)] = &[
        ("test%20file.txt", "test file.txt"),
        ("test%2520file.txt", "test%20file.txt"),
        ("%C3%B6%C3%A4%C3%BC%C3%B5.txt", "öäüõ.txt"),
        ("%c3%b6%c3%a4%c3%bc%c3%b5.txt", "öäüõ.txt"),
        ("öäüõ.txt", "öäüõ.txt"),
        (
            "0123456789~%23%25%26%28%29%3D%60%40%7B%5B%5D%7D%27.txt",
            "0123456789~#%&()=`@{[]}'.txt",
        ),
        ("a+b.txt", "a+b.txt"),
        ("%61%2Bb.txt", "a+b.txt"),
        ("dir%2Ffile.txt", "dir/file.txt"),
        // EN 319 162-1 A.6: an absolute path starts at the package root.
        ("/dir/file.txt", "dir/file.txt"),
    ];
    let work = account();
    Package::new(files).open(&work, |members| {
        for (at, (uri, name)) in cases.iter().enumerate() {
            let bytes = files
                .iter()
                .find(|(file, _)| file == name)
                .expect("a listed file")
                .1;
            let xml = claimed(FILE, &[uri], &[(uri, bytes)]);
            let result = verify(members, &xml, package_files()).expect("processed");
            assert_eq!(result.status, DsigStatus::Valid, "{uri}");
            assert_eq!(members.read()[at..], [*name], "{uri}");
        }

        // RFC 3986 §5.2.4: a dot segment as written is no part of the key.
        let xml = claimed(FILE, &["./dir/file.txt"], &[("dir/file.txt", b"nested")]);
        let result = verify(members, &xml, package_files()).expect("processed");
        assert_eq!(result.status, DsigStatus::Valid);
    });
}

#[test]
fn spellings_of_one_member_keep_their_own_references() {
    // Two References with the same URI share one read; another spelling of
    // the member is another key, and the application reads it for itself.
    // Each Reference keeps its own result.
    let work = account();
    Package::new(&[("a.txt", b"data")]).open(&work, |members| {
        let xml = claimed(
            FILE,
            &["a.txt", "a.txt", "%61.txt"],
            &[("a.txt", b"data"), ("%61.txt", b"other")],
        );
        let result = verify(members, &xml, package_files()).expect("processed");
        let statuses: Vec<_> = result
            .signed_info_references
            .iter()
            .map(|reference| reference.status)
            .collect();
        assert_eq!(
            statuses,
            [DsigStatus::Valid, DsigStatus::Valid, mismatch(2)]
        );
        assert_eq!(members.read(), ["a.txt", "a.txt"]);
    });
}

#[test]
fn a_reference_the_package_cannot_answer_is_unavailable() {
    // The signer's digest is right for the bytes it claims, and the package
    // holds a member each URI resembles; none of them may stand in for it.
    let files: &[(&str, &[u8])] = &[
        ("a.txt", b"data"),
        ("etc/passwd", b"data"),
        ("example.org/a.txt", b"data"),
        ("twice.txt", b"data"),
        ("twice.txt", b"data"),
    ];
    let work = account();
    let cases: &[(&str, &str)] = &[
        ("missing.txt", "no member"),
        ("A.TXT", "names are case-sensitive"),
        ("twice.txt", "an ambiguous member"),
        ("a.txt?version=2", "a query is no whole member"),
        ("a.txt?", "an empty query is a query"),
        ("../a.txt", "a path above the package root"),
        ("dir/%2E%2E/a.txt", "an escaped dot segment"),
        ("%FF.txt", "a name that is not UTF-8"),
        ("file:///etc/passwd", "the host's file system"),
        ("https://example.org/a.txt", "the network"),
        ("//example.org/a.txt", "an authority"),
        ("urn:a.txt", "another scheme"),
    ];
    Package::new(files).open(&work, |members| {
        for (uri, why) in cases {
            let xml = claimed(FILE, &[uri], &[(uri, b"data")]);
            // Every class is permitted: the package itself refuses.
            let result = verify(members, &xml, UriTypeSet::ALL).expect("processed");
            assert_eq!(result.status, unavailable(0), "{uri}: {why}");
        }
        assert_eq!(members.read(), Vec::<String>::new());
    });
}

#[test]
fn a_fragment_never_selects_the_whole_file() {
    // The resource is `a.xml` without the fragment (RFC 3986 §3.5), but the
    // Reference covers only what the fragment selects, which the default
    // policy refuses to dereference; the file is not even read.
    let work = account();
    Package::new(&[("a.xml", b"<a ID=\"part\"/>")]).open(&work, |members| {
        let xml = claimed(FILE, &["a.xml"], &[("a.xml", b"<a ID=\"part\"/>")])
            .replace("URI=\"a.xml\"", "URI=\"a.xml#part\"");
        // Sign the changed SignedInfo again, keeping its digest.
        let resigned = resign(&xml);
        let result = verify(members, &resigned, package_files()).expect("processed");
        assert_eq!(
            result.status,
            DsigStatus::Invalid(FailureReason::ReferenceProcessingFailure { ref_index: 0 })
        );
        assert_eq!(members.read(), Vec::<String>::new());
    });
}

/// `xml` with its HMAC computed again over the `SignedInfo` it holds.
fn resign(xml: &str) -> String {
    let start = xml
        .find("<ds:SignedInfo")
        .or_else(|| xml.find("<SignedInfo"));
    let info = &xml[start.expect("a SignedInfo")..];
    let end = info.rfind("SignedInfo>").expect("closed") + "SignedInfo>".len();
    let prefixed = info.starts_with("<ds:");
    let (open, declaration) = if prefixed {
        (
            "<ds:SignedInfo",
            " xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"",
        )
    } else {
        (
            "<SignedInfo",
            " xmlns=\"http://www.w3.org/2000/09/xmldsig#\"",
        )
    };
    let canonical =
        XmlDocument::parse(info[..end].replacen(open, &format!("{open}{declaration}"), 1))
            .expect("SignedInfo parses");
    let octets = xml_sec::c14n::canonicalize_xml(canonical.as_xml().as_bytes(), &c14n())
        .expect("SignedInfo canonicalizes");
    let value = xml_sec::xmldsig::SigningKey::sign(
        &HmacSigningKey::new(SECRET.to_vec()).expect("a key"),
        SignatureAlgorithm::HmacSha256,
        &octets,
    )
    .expect("the HMAC signs");
    let from = xml.find("SignatureValue>").expect("a value") + "SignatureValue>".len();
    let to = from + xml[from..].find('<').expect("closed");
    format!(
        "{}{}{}",
        &xml[..from],
        structured_base64::STANDARD
            .encode(&value)
            .expect("a short value"),
        &xml[to..]
    )
}

#[test]
fn an_undecodable_member_is_unavailable_and_changed_bytes_are_a_mismatch() {
    // Bytes the container cannot vouch for (a CRC failure) never reach the
    // digest; bytes consistently stored but not the signed ones do, and fail.
    let work = account();
    let xml = claimed(FILE, &["a.txt"], &[("a.txt", b"signed")]);
    let mut damaged = Package::new(&[("a.txt", b"signed")]);
    damaged.damage(b"signed", b"sIgned");
    damaged.open(&work, |members| {
        let result = verify(members, &xml, package_files()).expect("processed");
        assert_eq!(result.status, unavailable(0));
    });
    Package::new(&[("a.txt", b"sIgned")]).open(&work, |members| {
        let result = verify(members, &xml, package_files()).expect("processed");
        assert_eq!(result.status, mismatch(0));
    });
}

#[test]
fn a_supplied_member_needs_the_policy_s_permission() {
    // Holding the bytes is no permission: the default policy admits only
    // same-document References, and a local-only one no remote location.
    let work = account();
    Package::new(&[("a.txt", b"data")]).open(&work, |members| {
        let refused = |uri: &str, references: UriTypeSet| {
            let xml = claimed(FILE, &[uri], &[(uri, b"data")]);
            matches!(
                verify(members, &xml, references),
                Err(DsigError::Policy(PolicyViolation::Uri { .. }))
            )
        };
        let default = VerificationPolicy::default().uris.references;
        assert!(refused("a.txt", default));
        assert!(!refused("a.txt", package_files()));
        assert!(refused("https://example.org/a.txt", package_files()));
    });
}

#[test]
fn a_forged_signature_reads_no_member() {
    let work = account();
    Package::new(&[("a.txt", b"data")]).open(&work, |members| {
        let xml = claimed(FILE, &["a.txt"], &[("a.txt", b"data")]);
        // Another digest leaves the SignatureValue behind.
        let forged = xml.replacen("DigestValue>", "DigestValue>AAAA", 1);
        let result = verify(members, &forged, package_files()).expect("processed");
        assert_eq!(
            result.status,
            DsigStatus::Invalid(FailureReason::SignatureMismatch)
        );
        assert_eq!(members.read(), Vec::<String>::new());
    });
}

#[test]
fn a_member_longer_than_the_policy_takes_is_refused_unread() {
    let work = account();
    Package::new(&[("a.txt", b"0123456789")]).open(&work, |members| {
        let xml = claimed(FILE, &["a.txt"], &[("a.txt", b"0123456789")]);
        let document = XmlDocument::parse(&xml).expect("parses");
        let key = HmacVerificationKey::new(SECRET.to_vec()).expect("a key");
        let mut policy = VerificationPolicy::default();
        policy.uris.references = package_files();
        policy.resources.max_external_resource_bytes = 9;
        let context = VerifyContext::new().policy(policy).key(&key);
        let keys = context.reference_resource_keys(&document).expect("listed");
        let fetch = |key: &str, most: usize| members.fetch(key, most);
        let resources = LazyExternalResources::new(keys, &fetch);
        let refused = context.lazy_external_resources(&resources).verify(&xml);
        assert!(
            matches!(
                &refused,
                Err(DsigError::Policy(PolicyViolation::ResourceLimit {
                    maximum: 9,
                    actual: 10,
                    ..
                }))
            ),
            "{refused:?}"
        );
        assert_eq!(members.read(), Vec::<String>::new());
    });
}

#[test]
fn xml_base_decides_what_a_reference_names() {
    // The key is the URI resolved against XML Base. A relative base selects
    // a directory of the package; an absolute one leaves the package whatever
    // the Reference spells, and no member answers for it.
    let files: &[(&str, &[u8])] = &[("dir/a.txt", b"nested"), ("a.txt", b"root")];
    let based = |base: &str| {
        FILE.replacen(
            "<asic:XAdESSignatures",
            &format!("<asic:XAdESSignatures xml:base=\"{base}\""),
            1,
        )
    };
    let work = account();
    Package::new(files).open(&work, |members| {
        let xml = claimed(&based("dir/"), &["a.txt"], &[("dir/a.txt", b"nested")]);
        let result = verify(members, &xml, package_files()).expect("processed");
        assert_eq!(result.status, DsigStatus::Valid);
        assert_eq!(members.read(), ["dir/a.txt"]);

        for (base, key) in [
            ("file:///dir/", "file:///dir/a.txt"),
            ("https://example.org/", "https://example.org/a.txt"),
        ] {
            let xml = claimed(&based(base), &["a.txt"], &[(key, b"root")]);
            let result = verify(members, &xml, UriTypeSet::ALL).expect("processed");
            assert_eq!(result.status, unavailable(0), "{base}");
        }
        assert_eq!(members.read(), ["dir/a.txt"]);
    });
}
