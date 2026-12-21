#![cfg(feature = "xmldsig-sign")]
//! Each written entry of a verified Signature's `KeyInfo` compared with a
//! caller-given certificate, as verification read it.

use std::sync::Arc;

use structured_asn1::memory::{Memory, MemoryAccount, MemoryError, Work};
use structured_asn1::{Encoding, Limits, Parser};
use structured_base64::STANDARD;
use structured_pkix::Certificate;
use xml_sec::{
    XmlDocument, XmlDomDocument,
    c14n::{C14nAlgorithm, C14nMode},
    policy::{ResourcePolicy, VerificationPolicy, VerificationTrustMode},
    xmldsig::*,
};

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const DS11: &str = "http://www.w3.org/2009/xmldsig11#";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

type Failure = Box<dyn std::error::Error>;

fn account() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 22, 1 << 28)))
}

/// The caller's parser for certificates, funded by `memory`.
fn certificate_parser(memory: Memory) -> Parser {
    Parser::new(
        Encoding::Der,
        Limits {
            max_work: 1 << 24,
            ..Limits::default()
        },
        memory,
    )
}

/// `der` read by `parser`, as the caller hands it to a comparison.
fn read<'p>(parser: &'p Parser, der: &'p [u8]) -> Result<Certificate<'p>, Failure> {
    Ok(Certificate::read(parser, der, 0)?)
}

fn der(pem: &str) -> Result<Vec<u8>, Failure> {
    Ok(pem::parse(pem)?.into_contents())
}

fn signer() -> Result<Vec<u8>, Failure> {
    der(include_str!("fixtures/keys/rsa/rsa-2048-cert.pem"))
}

fn signer_public_key() -> Result<Vec<u8>, Failure> {
    der(include_str!("fixtures/keys/rsa/rsa-2048-pubkey.pem"))
}

fn other() -> Result<Vec<u8>, Failure> {
    der(include_str!("fixtures/keys/rsa/rsa-4096-cert.pem"))
}

fn base64(bytes: &[u8]) -> Result<String, Failure> {
    Ok(STANDARD.encode(bytes)?)
}

/// The certificate's details as `X509Data` writes them.
fn details(certificate: &[u8]) -> Result<ParsedX509Certificate, Failure> {
    let xml = format!(
        "<KeyInfo xmlns=\"{DS}\"><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo>",
        base64(certificate)?
    );
    let document = XmlDomDocument::parse(&xml)?;
    let info = parse_key_info(document.root_element())?;
    match info.sources.into_iter().next() {
        Some(KeyInfoSource::X509Data(mut data)) => Ok(data.parsed_certificates.remove(0)),
        _ => Err("no certificate parsed".into()),
    }
}

/// An enveloped RSA signature over `<root/>` with `key_info` inserted after
/// its value: the enveloped transform leaves it outside the signed content.
fn signed_with(key_info: &str) -> Result<XmlDocument, Failure> {
    let signer = RsaSigningKey::from_pkcs8_pem(include_str!("fixtures/keys/rsa/rsa-2048-key.pem"))?;
    let builder = SignatureBuilder::new(
        C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
        SignatureAlgorithm::RsaSha256,
    )
    .add_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("")
            .transform(Transform::Enveloped),
    );
    let mut xml = SignContext::new(&signer)
        .sign_with_builder("<root/>", &builder)?
        .output;
    // The second occurrence closes SignatureValue; its Base64 text holds no tag.
    let marker = "SignatureValue>";
    let open = xml.find(marker).ok_or("no SignatureValue")? + marker.len();
    let close = open + xml[open..].find(marker).ok_or("no SignatureValue end")? + marker.len();
    xml.insert_str(close, key_info);
    Ok(XmlDocument::parse(xml)?)
}

fn cryptographic_only() -> VerificationPolicy {
    let mut policy = VerificationPolicy::default();
    policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
    policy
}

fn id(document: &XmlDocument, value: &str) -> Result<xml_sec::NodeIdentity, Failure> {
    document
        .with_view(|view| view.node_for_id(value, &[]))
        .ok_or_else(|| format!("no element {value}").into())
}

/// Compare the listed elements of the only Signature with the DER
/// certificate `der`.
fn compare(
    document: &XmlDocument,
    entries: &[&str],
    der: &[u8],
) -> Result<Vec<KeyInfoEntryComparison>, Failure> {
    let parser = certificate_parser(account());
    let certificate = read(&parser, der)?;
    let nodes = entries
        .iter()
        .map(|entry| id(document, entry))
        .collect::<Result<Vec<_>, _>>()?;
    let resolver = DefaultKeyResolver::default();
    let context = VerifyContext::new()
        .policy(cryptographic_only())
        .key_resolver(&resolver);
    Ok(with_verified_request(
        document,
        &context,
        &VerificationRequest::default(),
        &account(),
        |session| {
            let signature = session.evidence().signatures()[0].identity();
            nodes
                .iter()
                .map(|node| {
                    session.compare_key_info_entry_in(signature, *node, &certificate, &account())
                })
                .collect()
        },
    )?)
}

/// A `KeyInfo` naming the signer once by every entry kind and key form.
fn naming_the_signer() -> Result<XmlDocument, Failure> {
    let certificate = signer()?;
    let parsed = details(&certificate)?;
    let ski = parsed
        .subject_key_identifier
        .clone()
        .ok_or("signer has an SKI")?;
    let KeyValueInfo::Rsa { modulus, exponent } =
        KeyValueInfo::from_spki_der(&signer_public_key()?, &ResourcePolicy::default())?
    else {
        return Err("signer key is RSA".into());
    };
    let key_info = format!(
        "<KeyInfo xmlns=\"{DS}\" xmlns:dsig11=\"{DS11}\">\
         <X509Data>\
         <X509Certificate Id=\"certificate\">{certificate}</X509Certificate>\
         <X509SKI Id=\"ski\">{ski}</X509SKI>\
         <X509SubjectName Id=\"subject\">{subject}</X509SubjectName>\
         <X509IssuerSerial Id=\"issuer\"><X509IssuerName>{issuer}</X509IssuerName>\
         <X509SerialNumber>{serial}</X509SerialNumber></X509IssuerSerial>\
         <dsig11:X509Digest Id=\"digest\" Algorithm=\"{SHA256}\">{digest}</dsig11:X509Digest>\
         <ext:Hint xmlns:ext=\"urn:example:extension\" Id=\"extension\"/>\
         </X509Data>\
         <KeyValue Id=\"value\"><RSAKeyValue><Modulus>{modulus}</Modulus>\
         <Exponent>{exponent}</Exponent></RSAKeyValue></KeyValue>\
         <dsig11:DEREncodedKeyValue Id=\"spki\">{spki}</dsig11:DEREncodedKeyValue>\
         </KeyInfo>",
        certificate = base64(&certificate)?,
        ski = base64(&ski)?,
        subject = parsed.subject_dn,
        issuer = parsed.issuer_dn,
        serial = parsed.serial_number_decimal,
        digest = base64(&compute_digest(DigestAlgorithm::Sha256, &certificate))?,
        modulus = base64(&modulus)?,
        exponent = base64(&exponent)?,
        spki = base64(&signer_public_key()?)?,
    );
    signed_with(&key_info)
}

const NAMING: [&str; 8] = [
    "certificate",
    "ski",
    "subject",
    "issuer",
    "digest",
    "extension",
    "value",
    "spki",
];

#[test]
fn every_entry_kind_matches_the_certificate_it_names() -> Result<(), Failure> {
    // XMLDSig 1.1 section 4.5.4: each X509Data entry refers to the
    // certificate holding the validation key, and a key value is that key.
    // An extension element names nothing.
    use KeyInfoEntryComparison::{Matches, Unrelated};
    let document = naming_the_signer()?;
    assert_eq!(
        compare(&document, &NAMING, &signer()?)?,
        [
            Matches, Matches, Matches, Matches, Matches, Unrelated, Matches, Matches
        ]
    );
    Ok(())
}

#[test]
fn every_entry_kind_mismatches_another_certificate() -> Result<(), Failure> {
    // The same written values, read against a certificate with another
    // subject, issuer, serial number, SKI and key, contradict it.
    use KeyInfoEntryComparison::{Mismatch, Unrelated};
    let other = other()?;
    assert!(
        details(&other)?.subject_key_identifier.is_some(),
        "the other certificate carries an SKI to contradict"
    );
    let document = naming_the_signer()?;
    assert_eq!(
        compare(&document, &NAMING, &other)?,
        [
            Mismatch, Mismatch, Mismatch, Mismatch, Mismatch, Unrelated, Mismatch, Mismatch
        ]
    );
    Ok(())
}

#[test]
fn an_ski_cannot_be_compared_with_a_certificate_without_one() -> Result<(), Failure> {
    // XMLDSig 1.1 section 4.5.4 defines X509SKI as the value of the subject
    // key identifier extension: without that extension there is nothing to
    // contradict, so the entry stays unchecked, never a mismatch.
    let without = rcgen::CertificateParams::new(Vec::<String>::new())
        .and_then(|mut params| {
            params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(Vec::new());
            params.self_signed(&rcgen::KeyPair::generate()?)
        })?
        .der()
        .to_vec();
    if details(&without)?.subject_key_identifier.is_some() {
        return Err("the generated certificate must carry no SKI".into());
    }
    let document = naming_the_signer()?;
    assert_eq!(
        compare(&document, &["ski"], &without)?,
        [KeyInfoEntryComparison::Unchecked]
    );
    Ok(())
}

#[test]
fn an_empty_value_the_policy_ignored_is_no_entry() -> Result<(), Failure> {
    // Under `EmptyX509Values::Ignore` an empty X509Certificate is not read,
    // so it names nothing; the certificate after it is still compared.
    let key_info = format!(
        "<KeyInfo xmlns=\"{DS}\"><X509Data><X509Certificate Id=\"empty\"> </X509Certificate>\
         <X509Certificate Id=\"certificate\">{}</X509Certificate></X509Data></KeyInfo>",
        base64(&signer()?)?
    );
    let document = signed_with(&key_info)?;
    let nodes = [id(&document, "empty")?, id(&document, "certificate")?];
    let resolver = DefaultKeyResolver::default();
    let mut policy = cryptographic_only();
    policy.xml.empty_x509_values = xml_sec::policy::EmptyX509Values::Ignore;
    let context = VerifyContext::new().policy(policy).key_resolver(&resolver);
    let der = signer()?;
    let parser = certificate_parser(account());
    let certificate = read(&parser, &der)?;
    let compared = with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &account(),
        |session| {
            let signature = session.evidence().signatures()[0].identity();
            nodes
                .iter()
                .map(|node| {
                    session.compare_key_info_entry_in(signature, *node, &certificate, &account())
                })
                .collect::<Result<Vec<_>, _>>()
        },
    )?;
    assert_eq!(
        compared,
        [
            KeyInfoEntryComparison::Unrelated,
            KeyInfoEntryComparison::Matches
        ]
    );
    Ok(())
}

#[test]
fn a_query_without_storage_cannot_fund_key_conversion_or_name_reading() -> Result<(), Failure> {
    // The query pays for everything the comparison does. With ample work and
    // exactly the storage the certificate entry takes, comparing the
    // certificate's bytes still answers, while turning a KeyValue into a key
    // and reading a subject name need storage the query cannot fund, so both
    // are refused instead of being paid by nobody.
    let document = naming_the_signer()?;
    let der = signer()?;
    let parser = certificate_parser(account());
    let certificate = read(&parser, &der)?;
    let entries = [
        id(&document, "certificate")?,
        id(&document, "value")?,
        id(&document, "subject")?,
    ];
    let resolver = DefaultKeyResolver::default();
    let context = VerifyContext::new()
        .policy(cryptographic_only())
        .key_resolver(&resolver);
    let storage = |limit| Memory::new(Arc::new(MemoryAccount::new(limit, 1 << 28)));
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &account(),
        |session| {
            let signature = session.evidence().signatures()[0].identity();
            let compare = |entry, query: &Memory| {
                session.compare_key_info_entry_in(signature, entry, &certificate, query)
            };
            // The least storage with which the certificate entry answers.
            let (mut low, mut high) = (0, 1 << 20);
            while low < high {
                let middle = usize::midpoint(low, high);
                if compare(entries[0], &storage(middle)).is_ok() {
                    high = middle;
                } else {
                    low = middle + 1;
                }
            }
            let starved = storage(low);
            assert_eq!(
                compare(entries[0], &starved).ok(),
                Some(KeyInfoEntryComparison::Matches)
            );
            for entry in &entries[1..] {
                let refused = compare(*entry, &starved);
                assert!(
                    matches!(
                        refused,
                        Err(DsigError::SharedExecution(MemoryError::LimitExceeded))
                    ),
                    "unfunded comparison answered {refused:?}"
                );
            }
            Ok(())
        },
    )?;
    Ok(())
}

#[test]
fn a_comparison_does_not_read_the_certificate_again() -> Result<(), Failure> {
    // The caller hands over a certificate its own parser already read.
    // Comparing it with the identical X509Certificate entry costs the query
    // the entry lookup and the byte comparison, less than reading the
    // certificate costs; a second read would charge the query that much again
    // and escape the ceiling of the parser that read it.
    let document = naming_the_signer()?;
    let entry = id(&document, "certificate")?;
    let der = signer()?;
    let producer = account();
    let parser = certificate_parser(producer.clone());
    let certificate = read(&parser, &der)?;
    let reading = producer.work_used();
    let resolver = DefaultKeyResolver::default();
    let context = VerifyContext::new()
        .policy(cryptographic_only())
        .key_resolver(&resolver);
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &account(),
        |session| {
            let signature = session.evidence().signatures()[0].identity();
            let query = account();
            assert_eq!(
                session
                    .compare_key_info_entry_in(signature, entry, &certificate, &query)
                    .ok(),
                Some(KeyInfoEntryComparison::Matches)
            );
            let spent = query.work_used();
            assert!(
                spent < reading,
                "the comparison cost the query {spent} units, one certificate read {reading}"
            );
            Ok(())
        },
    )?;
    Ok(())
}

#[test]
fn a_spent_certificate_parser_refuses_a_name_of_another_shape() -> Result<(), Failure> {
    // The signer's written subject has four RDNs, the intermediate CA's
    // subject six, so they cannot match, and a name comparison sees that
    // before comparing any RDN. Under a parser whose work ceiling is used up,
    // that comparison is still a step on the certificate's data: it is
    // refused, not answered.
    let der = der(include_str!("fixtures/keys/ca2cert.pem"))?;
    let document = naming_the_signer()?;
    let entry = id(&document, "subject")?;
    let [spent, ample] = [certificate_parser(account()), certificate_parser(account())];
    let [exhausted, fresh] = [read(&spent, &der)?, read(&ample, &der)?];
    // The parser's own ceiling is drained exactly, by halving charges: an
    // account's total can exceed what the parser counted, so it cannot say
    // where the ceiling lies.
    let draining = account();
    let execution = exhausted.execution_in(&draining);
    let drained: u64 = (0..u64::BITS)
        .rev()
        .map(|step| 1u64 << step)
        .filter(|&amount| execution.charge_work(amount).is_ok())
        .sum();
    assert!(
        drained > 0,
        "reading the certificate left the parser nothing"
    );
    assert!(execution.charge_work(1).is_err(), "the parser is not spent");
    let resolver = DefaultKeyResolver::default();
    let context = VerifyContext::new()
        .policy(cryptographic_only())
        .key_resolver(&resolver);
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &account(),
        |session| {
            let signature = session.evidence().signatures()[0].identity();
            assert_eq!(
                session
                    .compare_key_info_entry_in(signature, entry, &fresh, &account())
                    .map_err(|error| format!("{error:?}")),
                Ok(KeyInfoEntryComparison::Mismatch)
            );
            let refused =
                session.compare_key_info_entry_in(signature, entry, &exhausted, &account());
            assert!(
                matches!(
                    refused,
                    Err(DsigError::SharedExecution(MemoryError::WorkExceeded))
                ),
                "a spent certificate parser answered {refused:?}"
            );
            Ok(())
        },
    )?;
    Ok(())
}

#[test]
fn a_digest_the_query_execution_cannot_afford_is_refused() -> Result<(), Failure> {
    // A query execution can carry a tighter work ceiling than the account it
    // shares. Under the work the certificate entry costs, finding an entry
    // and comparing the certificate's bytes fit; also hashing the whole
    // certificate does not, so the digest comparison is refused. The hash is
    // charged to the query and leaves the verified session's account as it
    // was.
    let document = naming_the_signer()?;
    let der = signer()?;
    let certificate_reader = certificate_parser(account());
    let certificate = read(&certificate_reader, &der)?;
    let [plain, digest] = [id(&document, "certificate")?, id(&document, "digest")?];
    let resolver = DefaultKeyResolver::default();
    let context = VerifyContext::new()
        .policy(cryptographic_only())
        .key_resolver(&resolver);
    let ceiling = |max_work| {
        Parser::new(
            Encoding::Der,
            Limits {
                max_work,
                ..Limits::default()
            },
            account(),
        )
    };
    let shared = account();
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &shared,
        |session| {
            let signature = session.evidence().signatures()[0].identity();
            let compare = |entry, max_work| -> Result<_, DsigError> {
                let parser = ceiling(max_work);
                let reader = parser.read(&[], 0).map_err(|_| DsigError::InvalidRequest {
                    reason: "an empty source opens",
                })?;
                Ok(session.compare_key_info_entry_in(
                    signature,
                    entry,
                    &certificate,
                    &reader.execution(),
                ))
            };
            // The work a comparison asks of an ample query ceiling. Table
            // lookups pay for the collisions their random seed produces, so
            // one call may cost a few units more than another; the least of
            // several samples is the certificate entry's own cost.
            let spent = |entry| -> Result<u64, DsigError> {
                let query = account();
                let parser = Parser::new(
                    Encoding::Der,
                    Limits {
                        max_work: 1 << 24,
                        ..Limits::default()
                    },
                    query.clone(),
                );
                let reader = parser.read(&[], 0).map_err(|_| DsigError::InvalidRequest {
                    reason: "an empty source opens",
                })?;
                let before = query.work_used();
                let answer = session.compare_key_info_entry_in(
                    signature,
                    entry,
                    &certificate,
                    &reader.execution(),
                );
                assert_eq!(answer.ok(), Some(KeyInfoEntryComparison::Matches));
                Ok(u64::try_from(query.work_used() - before).unwrap_or(u64::MAX))
            };
            let mut least = u64::MAX;
            for _ in 0..16 {
                least = least.min(spent(plain)?);
            }
            let session_work = shared.work_used();
            let refused = compare(digest, least)?;
            assert!(
                matches!(
                    refused,
                    Err(DsigError::SharedExecution(MemoryError::WorkExceeded))
                ),
                "an unaffordable digest answered {refused:?}"
            );
            spent(digest)?;
            assert_eq!(
                shared.work_used(),
                session_work,
                "the digest is paid by the query, never by the session account"
            );
            Ok(())
        },
    )?;
    Ok(())
}

#[test]
fn entries_of_a_key_info_verification_did_not_read_are_unchecked() -> Result<(), Failure> {
    // A caller-supplied key leaves KeyInfo unread, so its entries carry no
    // value verification read: each is unchecked, never an error. A node
    // outside that KeyInfo is still refused as caller misuse.
    let document = naming_the_signer()?;
    let der = signer()?;
    let parser = certificate_parser(account());
    let certificate = read(&parser, &der)?;
    let entries = [id(&document, "certificate")?, id(&document, "value")?];
    let key = VerificationKey {
        algorithm: SignatureAlgorithm::RsaSha256,
        public_key_bytes: signer_public_key()?,
        certificate_der: None,
        name: None,
    };
    let context = VerifyContext::new().key(&key);
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &account(),
        |session| {
            let signature = session.evidence().signatures()[0].identity();
            for entry in entries {
                assert_eq!(
                    session
                        .compare_key_info_entry_in(signature, entry, &certificate, &account())
                        .ok(),
                    Some(KeyInfoEntryComparison::Unchecked)
                );
            }
            let root = session.view().root_element();
            assert!(matches!(
                session.compare_key_info_entry_in(signature, root, &certificate, &account()),
                Err(DsigError::InvalidRequest {
                    reason: "node is not an entry of the selected Signature's KeyInfo"
                })
            ));
            Ok(())
        },
    )?;
    Ok(())
}

#[test]
fn a_node_outside_key_info_and_exhausted_work_are_refused() -> Result<(), Failure> {
    // A node that is not an entry of this KeyInfo is caller misuse, not an
    // unrelated entry; exhausted query work refuses before any comparison.
    let document = naming_the_signer()?;
    let der = signer()?;
    let parser = certificate_parser(account());
    let certificate = read(&parser, &der)?;
    let entry = id(&document, "certificate")?;
    let resolver = DefaultKeyResolver::default();
    let context = VerifyContext::new()
        .policy(cryptographic_only())
        .key_resolver(&resolver);
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &account(),
        |session| {
            let signature = session.evidence().signatures()[0].identity();
            let root = session.view().root_element();
            assert!(matches!(
                session.compare_key_info_entry_in(signature, root, &certificate, &account()),
                Err(DsigError::InvalidRequest {
                    reason: "node is not an entry of the selected Signature's KeyInfo"
                })
            ));
            let exhausted = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 0)));
            assert!(matches!(
                session.compare_key_info_entry_in(signature, entry, &certificate, &exhausted),
                Err(DsigError::SharedExecution(MemoryError::WorkExceeded))
            ));
            Ok(())
        },
    )?;
    Ok(())
}
