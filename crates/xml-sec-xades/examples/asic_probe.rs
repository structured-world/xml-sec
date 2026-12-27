//! `ASiC` containers signed and verified through the public API, for
//! comparison with another implementation.
//!
//! `asic_probe create FIXTURES OUTPUT` signs one container per case with the
//! creation fixtures, writes each to `OUTPUT` under its case name and a trusted list naming
//! the fixture CAs as `OUTPUT/trust-list.xml`, then reports its own verdict on
//! every container. `asic_probe verify FIXTURES FILE...` reports the verdict on
//! containers made elsewhere. A report is one JSON object per line.

#[path = "../tests/support/asic.rs"]
mod package;
#[cfg(test)]
#[path = "support/asic_probe_tests.rs"]
mod tests;

use std::cell::RefCell;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use package::{Members, Package, SIGNATURES};
use structured_asn1::memory::{Memory, MemoryAccount};
use xml_sec::XmlDocument;
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::{Instant, SigningPolicy, VerificationPolicy};
use xml_sec::xmldsig::uri::LazyExternalResources;
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, DsigStatus, KeyResolverConfig, RsaSigningKey,
    SignatureAlgorithm, UriTypeSet, VerificationRequest, VerifyContext, compute_digest,
    with_verified_request,
};
use xml_sec_xades::properties::Properties;
use xml_sec_xades::{
    Assessment, DataObject, Envelope, Outcome, Placement, Prefixes, Request, Signer, create,
    validate_basic,
};

/// The root element of a container's signature file (EN 319 162-1 A.5).
const FILE: &str = "<asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\"></asic:XAdESSignatures>";
const SIMPLE: &str = "application/vnd.etsi.asic-s+zip";
const EXTENDED: &str = "application/vnd.etsi.asic-e+zip";
const BYTES: &str = "application/octet-stream";

/// A container file: its ZIP name and its bytes.
type File = (&'static str, &'static [u8]);

/// One container: what is signed, and what the container then holds.
struct Case {
    name: &'static str,
    media_type: &'static str,
    /// The files at signing time.
    files: &'static [File],
    /// The References' URIs as written.
    uris: &'static [&'static str],
    /// The files in the finished container, where they differ.
    stored: Option<&'static [File]>,
    /// Another `SignatureValue` than the signer's.
    forged: bool,
    /// The last file's stored bytes no longer match their CRC.
    damaged: bool,
}

const fn case(
    name: &'static str,
    media_type: &'static str,
    files: &'static [File],
    uris: &'static [&'static str],
) -> Case {
    Case {
        name,
        media_type,
        files,
        uris,
        stored: None,
        forged: false,
        damaged: false,
    }
}

const ONE: &[File] = &[("contract.txt", b"One file\n")];
const TWO: &[File] = &[("contract.txt", b"One file\n"), ("table.csv", b"a;b\n")];

const CASES: &[Case] = &[
    case("simple.asics", SIMPLE, ONE, &["contract.txt"]),
    case(
        "extended.asice",
        EXTENDED,
        &[
            ("contract.txt", b"One file\n"),
            ("annex/table.csv", b"a;b\n"),
        ],
        &["contract.txt", "annex/table.csv"],
    ),
    // Names that need percent escapes in a URI (RFC 3986 section 2.1).
    case(
        "escaped.asice",
        EXTENDED,
        &[
            ("test file.txt", b"space"),
            ("öäüõ.txt", b"umlauts"),
            ("0123456789~#%&()=`@{[]}'.txt", b"punctuation"),
        ],
        &[
            "test%20file.txt",
            "%C3%B6%C3%A4%C3%BC%C3%B5.txt",
            "0123456789~%23%25%26%28%29%3D%60%40%7B%5B%5D%7D%27.txt",
        ],
    ),
    // A name with the characters `%20` is escaped itself, and decoded once.
    case(
        "literal-escape.asice",
        EXTENDED,
        &[("test%20file.txt", b"literal")],
        &["test%2520file.txt"],
    ),
    // EN 319 162-1 A.6: an absolute path starts at the container root.
    case("root-path.asice", EXTENDED, ONE, &["/contract.txt"]),
    Case {
        stored: Some(&[("contract.txt", b"Changed.\n")]),
        ..case("changed.asics", SIMPLE, ONE, &["contract.txt"])
    },
    Case {
        stored: Some(&[("contract.txt", b"One file\n"), ("table.csv", b"b;a\n")]),
        ..case(
            "changed.asice",
            EXTENDED,
            TWO,
            &["contract.txt", "table.csv"],
        )
    },
    Case {
        stored: Some(ONE),
        ..case(
            "missing.asice",
            EXTENDED,
            TWO,
            &["contract.txt", "table.csv"],
        )
    },
    // The signature covers one of the two files.
    case("unsigned.asice", EXTENDED, TWO, &["contract.txt"]),
    Case {
        forged: true,
        ..case("forged.asice", EXTENDED, ONE, &["contract.txt"])
    },
    Case {
        damaged: true,
        ..case("damaged.asice", EXTENDED, ONE, &["contract.txt"])
    },
];

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn account() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 26, 1 << 30)))
}

fn read(directory: &Path, name: &str) -> Result<Vec<u8>, String> {
    std::fs::read(directory.join(name)).map_err(|error| format!("read {name}: {error}"))
}

/// The signer's key and chain, and the caller's trust.
struct Fixtures {
    root: Vec<u8>,
    intermediate: Vec<u8>,
    signer: Vec<u8>,
    key: RsaSigningKey,
    resolver: DefaultKeyResolver,
}

impl Fixtures {
    fn read(directory: &Path) -> Result<Self, String> {
        let root = read(directory, "root.der")?;
        let intermediate = read(directory, "intermediate.der")?;
        let pem = String::from_utf8(read(directory, "signer.key")?).map_err(text)?;
        Ok(Self {
            // libdigidocpp writes only the signer's certificate into KeyInfo:
            // the caller knows the CA between it and the root.
            resolver: DefaultKeyResolver::new(KeyResolverConfig {
                lookup_certs: vec![intermediate.clone()],
                trusted_certs: vec![root.clone()],
                ..KeyResolverConfig::default()
            }),
            root,
            intermediate,
            signer: read(directory, "signer.der")?,
            key: RsaSigningKey::from_pkcs8_pem(&pem).map_err(text)?,
        })
    }

    /// The files of a container are local external data, and nothing else is
    /// permitted beside the signature's own document.
    fn policy() -> VerificationPolicy {
        let mut policy = VerificationPolicy::default();
        policy.key_trust.verify_x509_chains = true;
        policy.key_trust.verification_time = Instant::new(1_800_000_000, 0);
        policy.uris.references = UriTypeSet::SAME_DOCUMENT.with_external_locations(true, false);
        policy
    }

    /// `xml` with one B-B signature over `objects`, whose octets `resources`
    /// holds.
    fn sign(
        &self,
        xml: &str,
        objects: Vec<DataObject<'_>>,
        resources: &std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Result<String, String> {
        let mut signing = SigningPolicy::default();
        signing.uris.references = UriTypeSet::SAME_DOCUMENT.with_external_locations(true, false);
        let context = VerifyContext::new()
            .policy(Self::policy())
            .key_resolver(&self.resolver);
        let request = VerificationRequest {
            external_resources: Some(resources),
            ..VerificationRequest::default()
        };
        let mut document = XmlDocument::parse(xml).map_err(text)?;
        create(
            &mut document,
            &Signer {
                key: &self.key,
                provider: xml_sec::provider::default_provider(),
                policy: &signing,
                chain: &[&self.signer, &self.intermediate],
                method: SignatureAlgorithm::RsaSha256,
                digest: DigestAlgorithm::Sha256,
                canonicalization: C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
                prefixes: Prefixes::default(),
            },
            Request {
                id: "sig",
                signing_time: "2026-10-18T12:00:00Z",
                objects,
                placement: Placement::DocumentEnd,
                resources: Some(resources),
                id_attributes: &[],
                properties: Properties::default(),
            },
            &Assessment {
                context: &context,
                request: &request,
                certificates: &[&self.root],
            },
            &account(),
        )
        .map_err(text)?;
        Ok(document.as_xml().to_owned())
    }

    fn container(&self, case: &Case) -> Result<Package, String> {
        let xml = Package::new(case.files).open(&account(), |members| {
            let objects = case
                .uris
                .iter()
                .map(|uri| DataObject::Detached {
                    uri,
                    mime_type: BYTES,
                })
                .collect();
            self.sign(FILE, objects, &members.resources(case.uris.iter().copied()))
        })?;
        let xml = if case.forged { forged(&xml)? } else { xml };
        let stored = case.stored.unwrap_or(case.files);
        let manifest = manifest(case.media_type, stored);
        // EN 319 162-1 A.1: `mimetype` is the first entry, stored.
        let mut entries: Vec<(&str, &[u8])> = vec![("mimetype", case.media_type.as_bytes())];
        entries.extend_from_slice(stored);
        if case.media_type == EXTENDED {
            entries.push(("META-INF/manifest.xml", manifest.as_bytes()));
        }
        entries.push((SIGNATURES, xml.as_bytes()));
        let mut container = Package::new(&entries);
        if let (true, Some((_, bytes))) = (case.damaged, stored.last()) {
            container.damage(bytes, &bytes.to_ascii_uppercase());
        }
        Ok(container)
    }

    /// A trusted list (ETSI TS 119 612) of one provider whose CA/QC services
    /// are the fixture CAs, signed by the fixture signer as its operator.
    fn trusted_list(&self) -> Result<String, String> {
        let base64 = |der: &[u8]| {
            structured_base64::STANDARD
                .encode(der)
                .map_err(|e| format!("{e:?}"))
        };
        let mut services = String::new();
        for (name, der) in [("Root", &self.root), ("Intermediate", &self.intermediate)] {
            write!(
                services,
                "{}",
                SERVICE
                    .replace("NAME", name)
                    .replace("CERTIFICATE", &base64(der)?)
            )
            .map_err(text)?;
        }
        self.sign(
            &TRUSTED_LIST.replace("SERVICES", &services),
            vec![DataObject::Document {
                mime_type: "text/xml",
                envelope: Envelope::Enveloped,
            }],
            &std::collections::BTreeMap::new(),
        )
    }

    /// What this crate finds in the container's signature file `file`.
    fn verdict(&self, members: &Members<'_>, file: &str) -> Result<serde_json::Value, String> {
        let work = account();
        let xml = members
            .fetch(file, usize::MAX)
            .map_err(|_| format!("no readable {file}"))?;
        let document = XmlDocument::parse(String::from_utf8(xml).map_err(text)?).map_err(text)?;
        let listing = VerifyContext::new().policy(Self::policy());
        let keys = listing.reference_resource_keys(&document).map_err(text)?;
        // The digest of each file the signature was given, by its ZIP name: a
        // name alone does not show which bytes were signed.
        let files = RefCell::new(serde_json::Map::new());
        let fetch = |key: &str, most: usize| {
            let bytes = members.fetch(key, most)?;
            if let Some(name) = members.read().pop() {
                files.borrow_mut().insert(name, sha256(&bytes).into());
            }
            Ok(bytes)
        };
        let resources = LazyExternalResources::new(keys, &fetch);
        let context = VerifyContext::new()
            .policy(Self::policy())
            .key_resolver(&self.resolver)
            .lazy_external_resources(&resources);
        let mut verdict = with_verified_request(
            &document,
            &context,
            &VerificationRequest::default(),
            &work,
            |session| {
                let accepted = session.evidence().accepted(&document)?;
                let entry = &session.evidence().signatures()[0];
                let (status, references) = match entry.result() {
                    Ok(result) => (
                        status(result.status),
                        result
                            .signed_info_references
                            .iter()
                            .filter(|reference| !reference.uri.starts_with('#'))
                            .map(|reference| {
                                serde_json::json!([reference.uri, status(reference.status)])
                            })
                            .collect(),
                    ),
                    Err(error) => (error.to_string(), Vec::new()),
                };
                let certificates: [&[u8]; 2] = [&self.root, &self.intermediate];
                let level = validate_basic(&session, entry.identity(), &certificates, |report| {
                    report.all_root_requirements_met()
                });
                Ok(serde_json::json!({
                    "status": status,
                    "basic": accepted && matches!(level, Ok(Outcome::Assessed(true))),
                    "level": format!("{level:?}"),
                    "references": references,
                }))
            },
        )
        .map_err(text)?;
        verdict["members"] = files.take().into();
        Ok(verdict)
    }
}

/// The status of a signature or a Reference: `valid` or why not.
fn status(status: DsigStatus) -> String {
    match status {
        DsigStatus::Valid => "valid".to_owned(),
        DsigStatus::Invalid(reason) => {
            let reason = format!("{reason:?}");
            reason
                .split_once(' ')
                .map_or(reason.as_str(), |(name, _)| name)
                .to_owned()
        }
        other => format!("{other:?}"),
    }
}

/// `xml` with the first two characters of its `SignatureValue` exchanged for others.
fn forged(xml: &str) -> Result<String, String> {
    let at = xml.find("SignatureValue").ok_or("no SignatureValue")?;
    let start = at + xml[at..].find('>').ok_or("an open tag")? + 1;
    let replacement = if xml[start..].starts_with("AA") {
        "BB"
    } else {
        "AA"
    };
    Ok(format!(
        "{}{replacement}{}",
        &xml[..start],
        &xml[start + 2..]
    ))
}

/// The `OpenDocument` manifest an ASiC-E container describes its files with.
fn manifest(media_type: &str, files: &[File]) -> String {
    let mut entries = String::new();
    for (name, media_type) in
        std::iter::once(("/", media_type)).chain(files.iter().map(|(name, _)| (*name, BYTES)))
    {
        let name = name.replace('&', "&amp;");
        write!(
            entries,
            "<manifest:file-entry manifest:full-path=\"{name}\" manifest:media-type=\"{media_type}\"/>"
        )
        .expect("a String accepts every write");
    }
    format!(
        "<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" manifest:version=\"1.2\">{entries}</manifest:manifest>"
    )
}

const SERVICE: &str = concat!(
    "<TSPService><ServiceInformation>",
    "<ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>",
    "<ServiceName><Name xml:lang=\"en\">NAME</Name></ServiceName>",
    "<ServiceDigitalIdentity><DigitalId><X509Certificate>CERTIFICATE</X509Certificate></DigitalId></ServiceDigitalIdentity>",
    "<ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>",
    "<StatusStartingTime>2025-01-01T00:00:00Z</StatusStartingTime>",
    // The fixture signer states no qualification itself; the list does.
    "<ServiceInformationExtensions><Extension Critical=\"false\">",
    "<q:Qualifications xmlns:q=\"http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#\">",
    "<q:QualificationElement><q:Qualifiers>",
    "<q:Qualifier uri=\"http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForESig\"/>",
    "<q:Qualifier uri=\"http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithQSCD\"/>",
    "</q:Qualifiers><q:CriteriaList assert=\"all\"><q:KeyUsage>",
    "<q:KeyUsageBit name=\"nonRepudiation\">true</q:KeyUsageBit>",
    "</q:KeyUsage></q:CriteriaList></q:QualificationElement></q:Qualifications>",
    "</Extension></ServiceInformationExtensions>",
    "</ServiceInformation></TSPService>",
);

/// Valid as long as the fixture certificates are.
const TRUSTED_LIST: &str = concat!(
    "<TrustServiceStatusList xmlns=\"http://uri.etsi.org/02231/v2#\" TSLTag=\"http://uri.etsi.org/19612/TSLTag\">",
    "<SchemeInformation><TSLVersionIdentifier>5</TSLVersionIdentifier><TSLSequenceNumber>1</TSLSequenceNumber>",
    "<TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric</TSLType>",
    "<SchemeOperatorName><Name xml:lang=\"en\">Test operator</Name></SchemeOperatorName>",
    "<SchemeOperatorAddress><PostalAddresses><PostalAddress xml:lang=\"en\"><StreetAddress>1 Test Street</StreetAddress>",
    "<Locality>Test</Locality><CountryName>EU</CountryName></PostalAddress></PostalAddresses>",
    "<ElectronicAddress><URI xml:lang=\"en\">https://example.org/</URI></ElectronicAddress></SchemeOperatorAddress>",
    "<SchemeName><Name xml:lang=\"en\">Test list</Name></SchemeName>",
    "<SchemeInformationURI><URI xml:lang=\"en\">https://example.org/</URI></SchemeInformationURI>",
    "<StatusDeterminationApproach>http://uri.etsi.org/TrstSvc/TrustedList/StatusDetn/EUappropriate</StatusDeterminationApproach>",
    "<HistoricalInformationPeriod>65535</HistoricalInformationPeriod>",
    "<ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime>",
    "<NextUpdate><dateTime>2044-12-31T00:00:00Z</dateTime></NextUpdate></SchemeInformation>",
    "<TrustServiceProviderList><TrustServiceProvider><TSPInformation>",
    "<TSPName><Name xml:lang=\"en\">Test provider</Name></TSPName>",
    "<TSPAddress><PostalAddresses><PostalAddress xml:lang=\"en\"><StreetAddress>1 Test Street</StreetAddress>",
    "<Locality>Test</Locality><CountryName>EU</CountryName></PostalAddress></PostalAddresses>",
    "<ElectronicAddress><URI xml:lang=\"en\">https://example.org/</URI></ElectronicAddress></TSPAddress>",
    "<TSPInformationURI><URI xml:lang=\"en\">https://example.org/</URI></TSPInformationURI></TSPInformation>",
    "<TSPServices>SERVICES</TSPServices></TrustServiceProvider></TrustServiceProviderList>",
    "</TrustServiceStatusList>",
);

/// The verdict on `package`, whose signature file is
/// `META-INF/signatures.xml` or, as libdigidocpp names it, `signatures0.xml`.
fn outcome(fixtures: &Fixtures, package: &Package) -> Result<serde_json::Value, String> {
    let mut verdict = package.try_open(&account(), |members| {
        fixtures.verdict(members, SIGNATURES).or_else(|first| {
            fixtures
                .verdict(members, "META-INF/signatures0.xml")
                .map_err(|second| format!("{first}; {second}"))
        })
    })??;
    verdict["sha256"] = sha256(&package.0).into();
    Ok(verdict)
}

/// SHA-256 of `bytes` in lowercase hex: the container a verdict is about.
fn sha256(bytes: &[u8]) -> String {
    compute_digest(DigestAlgorithm::Sha256, bytes)
        .iter()
        .fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").expect("a String accepts every write");
            hex
        })
}

/// Print the verdict on the container at `path`.
fn report(fixtures: &Fixtures, path: &Path) -> Result<(), String> {
    let package = Package(std::fs::read(path).map_err(text)?);
    let mut verdict = outcome(fixtures, &package)?;
    verdict["container"] = path
        .file_name()
        .ok_or("a container file")?
        .to_string_lossy()
        .into();
    println!("{verdict}");
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    match args.as_slice() {
        [action, fixtures, output] if action.as_os_str() == "create" => {
            let fixtures = Fixtures::read(fixtures)?;
            std::fs::create_dir_all(output).map_err(text)?;
            let write = |name: &str, bytes: &[u8]| {
                std::fs::write(output.join(name), bytes)
                    .map_err(|error| format!("write {name}: {error}"))
            };
            write("trust-list.xml", fixtures.trusted_list()?.as_bytes())?;
            for case in CASES {
                write(case.name, &fixtures.container(case)?.0)?;
                report(&fixtures, &output.join(case.name))?;
            }
            Ok(())
        }
        [action, fixtures, files @ ..] if action.as_os_str() == "verify" => {
            let fixtures = Fixtures::read(fixtures)?;
            files.iter().try_for_each(|path| report(&fixtures, path))
        }
        _ => Err("usage: asic_probe create FIXTURES OUTPUT | verify FIXTURES FILE...".into()),
    }
}
