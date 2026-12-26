#![cfg(feature = "experimental-pq")]

use der::Decode;
use xml_sec::provider::{
    CryptoProvider, KeyDecapsulationKey, KeyEncapsulationAlgorithm, MlKemPrivateKeyEncoding,
    RustCryptoMlKemPrivateKey, RustCryptoMlKemPublicKey, RustCryptoProvider,
};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("tests/fixtures/xmldsig/keys/ml-kem")
            .join(name),
    )
    .expect("imported ML-KEM fixture")
}

/// The version `oracle --version` reports. An oracle that cannot report one
/// is broken, not the release: its failures must not pass for the release's
/// refusals.
fn oracle_version(oracle: &std::ffi::OsStr) -> (u16, u16, u16) {
    let output = std::process::Command::new(oracle)
        .arg("--version")
        .output()
        .expect("the oracle runs");
    assert!(output.status.success(), "the oracle reports its version");
    let text = String::from_utf8(output.stdout).expect("a UTF-8 version report");
    let mut parts = text
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("a version in {text:?}"))
        .split('.');
    let mut next = || {
        parts
            .next()
            .and_then(|part| part.parse::<u16>().ok())
            .unwrap_or_else(|| panic!("a version in {text:?}"))
    };
    (next(), next(), next())
}

fn fixture_path(path: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests/fixtures")
        .join(path)
}

#[test]
fn xml_inventory_imports_standard_ml_kem_spki() {
    // A DEREncodedKeyValue is an SPKI, never a private-key container.
    use xml_sec::key_manager::{KeyInventory, KeyUsage};
    let key = RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem512, &[7; 64])
        .expect("seed");
    let der = key.public_key().to_spki_der().expect("SPKI");
    let xml = format!(
        "<Keys xmlns=\"http://www.aleksey.com/xmlsec/2002\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyName>recipient</KeyName><DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">{}</DEREncodedKeyValue></KeyInfo></Keys>",
        structured_base64::STANDARD
            .encode(der.as_bytes())
            .expect("test encoding")
    );
    let policy = xml_sec::policy::VerificationPolicy::default();
    let inventory =
        KeyInventory::from_xml_bytes(xml.as_bytes(), &policy, xml_sec::XmlBackend::default())
            .expect("standard SPKI imports");
    assert_eq!(inventory.public_keys().len(), 1);
    assert!(inventory.public_keys()[0].usages.allows(KeyUsage::Encrypt));
    assert!(!inventory.public_keys()[0].usages.allows(KeyUsage::Verify));
    let bounded = xml_sec::policy::VerificationPolicy {
        resources: xml_sec::policy::ResourcePolicy {
            max_external_resource_total_bytes: xml.len(),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(matches!(
        KeyInventory::from_xml_bytes(xml.as_bytes(), &bounded, xml_sec::XmlBackend::default()),
        Err(xml_sec::key_manager::KeyStoreError::Policy(_))
    ));
    let duplicate = xml.replace("</KeyInfo>", "<DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">AA==</DEREncodedKeyValue></KeyInfo>");
    assert!(
        KeyInventory::from_xml_bytes(
            duplicate.as_bytes(),
            &policy,
            xml_sec::XmlBackend::default()
        )
        .is_err()
    );
    let private = xml.replace(
        &structured_base64::STANDARD
            .encode(der.as_bytes())
            .expect("test encoding"),
        &structured_base64::STANDARD
            .encode(
                key.to_pkcs8_der(MlKemPrivateKeyEncoding::Seed)
                    .expect("PKCS8")
                    .as_bytes(),
            )
            .expect("test encoding"),
    );
    assert!(
        KeyInventory::from_xml_bytes(private.as_bytes(), &policy, xml_sec::XmlBackend::default())
            .is_err()
    );
}

/// Run the CLI and require success.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn run_cli(arguments: &[&std::ffi::OsStr]) -> std::process::Output {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// Write a public XML key store holding the ML-KEM recipient and an unrelated
/// verification-only key.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn write_kem_store(directory: &std::path::Path, size: u16) -> std::path::PathBuf {
    let public = fixture_path(&format!("xmldsig/keys/ml-kem/ml-kem-{size}-pubkey.pem"));
    // RFC 9935 SPKI inside XMLDSig 1.1 DEREncodedKeyValue reaches the
    // same provider key as a standalone PEM, without custom XML key types.
    let pem = std::fs::read_to_string(&public).expect("public PEM");
    let (_, spki) = pkcs8::Document::from_pem(&pem).expect("SPKI PEM");
    // An unrelated verification-only key must not make the KEM recipient
    // ambiguous: permissions are filtered before name/ambiguity selection.
    let ed = fixture_path("xmldsig/keys/eddsa/eddsa-ed25519-pubkey.der");
    let store = directory.join(format!("keys-{size}.xml"));
    std::fs::write(&store, format!(
        "<Keys xmlns=\"http://www.aleksey.com/xmlsec/2002\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyName>TestKeyName-ml-kem-{size}</KeyName><DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">{}</DEREncodedKeyValue></KeyInfo><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyName>unrelated</KeyName><DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">{}</DEREncodedKeyValue></KeyInfo></Keys>",
        structured_base64::STANDARD
            .encode(spki.as_bytes())
            .expect("test encoding"),
        structured_base64::STANDARD
            .encode(&std::fs::read(ed).expect("Ed25519 SPKI"))
            .expect("test encoding")
    )).expect("mixed public store");
    store
}

/// Sign with the public store and require that only the protected private
/// key, with its password, verifies the result.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn check_kem_signing(
    directory: &std::path::Path,
    size: u16,
    store: &std::path::Path,
    private: &std::path::Path,
) {
    let template = fixture_path(&format!(
        "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-{size}.tmpl"
    ));
    let signed = directory.join(format!("signed-{size}.xml"));
    let anonymous_template = directory.join(format!("anonymous-{size}.tmpl"));
    let template_xml = std::fs::read_to_string(&template).expect("KEM template");
    let without_name =
        template_xml.replace(&format!("<KeyName>TestKeyName-ml-kem-{size}</KeyName>"), "");
    assert_ne!(without_name, template_xml);
    std::fs::write(&anonymous_template, without_name).expect("unnamed recipient template");
    run_cli(&[
        "sign".as_ref(),
        "--keys-file".as_ref(),
        store.as_os_str(),
        "--output".as_ref(),
        signed.as_os_str(),
        anonymous_template.as_os_str(),
    ]);
    run_cli(&[
        "sign".as_ref(),
        "--keys-file".as_ref(),
        store.as_os_str(),
        "--output".as_ref(),
        signed.as_os_str(),
        template.as_os_str(),
    ]);
    run_cli(&[
        "verify".as_ref(),
        "--insecure".as_ref(),
        "--pkcs8-pem".as_ref(),
        private.as_os_str(),
        "--pwd".as_ref(),
        "secret123".as_ref(),
        signed.as_os_str(),
    ]);
    let wrong_source = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["verify", "--insecure", "--keys-file"])
        .arg(store)
        .arg(&signed)
        .output()
        .expect("CLI");
    assert!(!wrong_source.status.success());
    let diagnostic = String::from_utf8_lossy(&wrong_source.stderr);
    assert!(
        diagnostic.contains("--keys-file")
            && diagnostic.contains("verify")
            && diagnostic.contains("--pkcs8-pem"),
        "{diagnostic}"
    );
    if let Some(oracle) = std::env::var_os("XMLSEC1_BIN") {
        // An enabled independent oracle must verify the complete XML binding.
        let raw = fixture_path(&format!("xmldsig/keys/ml-kem/ml-kem-{size}-key.pem"));
        let output = std::process::Command::new(&oracle)
            .args([
                "--verify",
                "--enabled-key-data",
                "key-name,enc-key",
                &format!("--privkey-pem:TestKeyName-ml-kem-{size}"),
            ])
            .arg(raw)
            .arg(&signed)
            .output()
            .unwrap();
        // The library writes master's ML-KEM URIs (libxmlsec1 1.3.14); the
        // 1.3.13 release knows only its experimental ones and refuses them.
        assert_eq!(
            output.status.success(),
            oracle_version(&oracle) >= (1, 3, 14),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // As libxmlsec1 above, the compatibility policy takes the recipient key
    // for the trusted key, so no --insecure is needed.
    let trusted = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["verify", "--pkcs8-pem"])
        .arg(private)
        .args(["--pwd", "secret123"])
        .arg(&signed)
        .output()
        .unwrap();
    assert!(
        trusted.status.success(),
        "{}",
        String::from_utf8_lossy(&trusted.stderr)
    );
    let wrong = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["verify", "--insecure", "--pkcs8-pem"])
        .arg(private)
        .args(["--pwd", "wrong"])
        .arg(&signed)
        .output()
        .unwrap();
    assert!(!wrong.status.success());
}

/// Encryption template for `size`, rewritten to AES-256 when the build lacks AES-192.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn kem_encryption_template(directory: &std::path::Path, size: u16) -> std::path::PathBuf {
    let width = match size {
        512 => 128,
        768 => 192,
        _ => 256,
    };
    let encryption = fixture_path(&format!(
        "xmlenc/aleksey-xmlenc-01/enc-aes{width}gcm-kt-ml-kem-{size}.tmpl"
    ));
    if size == 768 && !cfg!(feature = "legacy-algorithms") {
        // The full donor template runs in the legacy-capability matrix.
        // The alloc/default capability build still exercises ML-KEM-768
        // through AES-256 instead of requesting uncompiled AES-192.
        let supported = directory.join("aes256-ml-kem-768.tmpl");
        let template = std::fs::read_to_string(&encryption).unwrap().replace(
            "http://www.w3.org/2009/xmlenc11#aes192-gcm",
            "http://www.w3.org/2009/xmlenc11#aes256-gcm",
        );
        std::fs::write(&supported, template).unwrap();
        supported
    } else {
        encryption
    }
}

/// Decrypt our CLI's ciphertext with the independent oracle, when enabled.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn oracle_decrypts_kem_output(size: u16, encrypted: &std::path::Path) {
    let Some(oracle) = std::env::var_os("XMLSEC1_BIN") else {
        return;
    };
    // Both CLIs replace Type=Content inside the owning data document, so the oracle
    // decrypts our output file unchanged.
    let raw = fixture_path(&format!("xmldsig/keys/ml-kem/ml-kem-{size}-key.pem"));
    let output = std::process::Command::new(&oracle)
        .args([
            "--decrypt",
            "--enabled-key-data",
            "key-name,enc-key",
            &format!("--privkey-pem:TestKeyName-ml-kem-{size}"),
        ])
        .arg(raw)
        .arg(encrypted)
        .output()
        .unwrap();
    // The library writes master's ML-KEM URIs (libxmlsec1 1.3.14); the
    // 1.3.13 release knows only its experimental ones and refuses them.
    if oracle_version(&oracle) < (1, 3, 14) {
        assert!(
            !output.status.success(),
            "the release refuses master's URIs"
        );
        return;
    }
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let c14n = xml_sec::c14n::C14nAlgorithm::new(xml_sec::c14n::C14nMode::Inclusive1_0, false);
    assert_eq!(
        xml_sec::c14n::canonicalize_xml(&output.stdout, &c14n).unwrap(),
        b"<test>ML-KEM CLI plaintext</test>"
    );
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_establishes_keys_for_sign_verify_encrypt_decrypt() {
    // Exercise the real executable and protected-key import, not only core APIs.
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    for size in [512, 768, 1024] {
        let store = write_kem_store(directory, size);
        let private = fixture_path(&format!("xmldsig/keys/ml-kem/ml-kem-{size}-key.p8-pem"));
        check_kem_signing(directory, size, &store, &private);
        let data = directory.join("plaintext");
        std::fs::write(&data, b"<test>ML-KEM CLI plaintext</test>").unwrap();
        let encryption = kem_encryption_template(directory, size);
        let encrypted = directory.join(format!("encrypted-{size}.xml"));
        let decrypted = directory.join(format!("decrypted-{size}"));
        run_cli(&[
            "encrypt".as_ref(),
            "--keys-file".as_ref(),
            store.as_os_str(),
            "--xml-data".as_ref(),
            data.as_os_str(),
            "--output".as_ref(),
            encrypted.as_os_str(),
            encryption.as_os_str(),
        ]);
        run_cli(&[
            "decrypt".as_ref(),
            "--pkcs8-pem".as_ref(),
            private.as_os_str(),
            "--pwd".as_ref(),
            "secret123".as_ref(),
            "--output".as_ref(),
            decrypted.as_os_str(),
            encrypted.as_os_str(),
        ]);
        // These donor templates specify Type=Content: like libxmlsec1, encryption keeps
        // the data root and decryption restores the whole data document.
        assert_eq!(
            std::fs::read(decrypted).unwrap(),
            b"<test>ML-KEM CLI plaintext</test>"
        );
        oracle_decrypts_kem_output(size, &encrypted);
    }
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_decrypt_resolves_referenced_kem_key_info() {
    // XMLDSig 1.1 section 4.5.10 permits a same-document KeyInfoReference.
    // Recipient selection must follow the same source graph as core decryption.
    let mut xml = std::fs::read_to_string(fixture_path(
        "xmlenc/aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512.xml",
    ))
    .unwrap();
    let start = xml.find("<ds:KeyInfo>").unwrap();
    let end = xml.find("</EncryptedKey>").unwrap() + "</EncryptedKey>".len();
    let end = end + xml[end..].find("</ds:KeyInfo>").unwrap() + "</ds:KeyInfo>".len();
    let referenced = xml[start..end].replacen(
        "<ds:KeyInfo>",
        "<ds:KeyInfo xmlns=\"http://www.w3.org/2001/04/xmlenc#\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"recipient\">",
        1,
    );
    xml.replace_range(start..end, "<ds:KeyInfo><dsig11:KeyInfoReference xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#recipient\"/></ds:KeyInfo>");
    xml.insert_str(xml.find("</PaymentInfo>").unwrap(), &referenced);
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("referenced.xml");
    std::fs::write(&input, &xml).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["decrypt", "--pkcs8-pem"])
        .arg(fixture_path("xmldsig/keys/ml-kem/ml-kem-512-key.p8-pem"))
        .args(["--pwd", "secret123"])
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("<Number>")
    );
    // Caller ID registrations must reach the referenced-source parser as well
    // as start-node selection; do not silently fall back to built-in Id.
    std::fs::write(
        &input,
        xml.replace("Id=\"recipient\"", "Token=\"recipient\""),
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["decrypt", "--id-attr:Token", "KeyInfo", "--pkcs8-pem"])
        .arg(fixture_path("xmldsig/keys/ml-kem/ml-kem-512-key.p8-pem"))
        .args(["--pwd", "secret123"])
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Invalid source references are rejected before attempting private-key I/O.
    std::fs::write(
        &input,
        xml.replace("URI=\"#recipient\"", "URI=\"#missing\""),
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["decrypt", "--pkcs8-der", "does-not-exist.der"])
        .arg(&input)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("does-not-exist.der"));
}

#[test]
fn all_donor_hmac_encapsulation_ciphertexts_verify() {
    // The public facade consumes complete independent donor signatures; test
    // code must not decapsulate and inject a raw HMAC key on its behalf.
    for size in [512, 768, 1024] {
        let xml = std::fs::read_to_string(fixture_path(&format!(
            "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-{size}.xml"
        )))
        .expect("signed donor XML");
        let key =
            RustCryptoMlKemPrivateKey::from_pkcs8_der(&fixture(&format!("ml-kem-{size}-key.der")))
                .unwrap();
        let mut policy = xml_sec::policy::VerificationPolicy::default();
        policy
            .key_establishment
            .encapsulation_algorithms
            .insert(key.algorithm());
        policy.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
        let result = xml_sec::xmldsig::VerifyContext::new()
            .decapsulation_key(&key)
            .policy(policy)
            .verify(&xml)
            .expect("donor verification");
        assert_eq!(
            result.status,
            xml_sec::xmldsig::DsigStatus::Valid,
            "ML-KEM-{size}"
        );
    }
}

/// The donor KEM/HMAC signature of `size`, its recipient key and the
/// ciphertext of the mechanism it carries.
fn donor_hmac_encapsulation(size: u16) -> (String, RustCryptoMlKemPrivateKey, Vec<u8>) {
    let xml = std::fs::read_to_string(fixture_path(&format!(
        "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-{size}.xml"
    )))
    .expect("signed donor XML");
    let key =
        RustCryptoMlKemPrivateKey::from_pkcs8_der(&fixture(&format!("ml-kem-{size}-key.der")))
            .unwrap();
    let document = xml_sec::Document::parse(&xml).unwrap();
    let node = document
        .root_element()
        .descendants()
        .find(|node| xml_sec::key_establishment::encapsulation_algorithm(*node).is_some())
        .expect("the donor's EncryptedKey");
    let ciphertext = xml_sec::key_establishment::parse_encapsulation(node, false)
        .unwrap()
        .ciphertext()
        .to_vec();
    (xml, key, ciphertext)
}

/// A verification policy granting `algorithm` under `mode`.
fn kem_verification(
    algorithm: KeyEncapsulationAlgorithm,
    mode: xml_sec::policy::VerificationTrustMode,
) -> xml_sec::policy::VerificationPolicy {
    let mut policy = xml_sec::policy::VerificationPolicy::default();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(algorithm);
    policy.key_trust.mode = mode;
    policy
}

#[test]
fn an_established_key_verifies_only_its_own_encapsulation() {
    // A caller that already recovered the HMAC key (as the C library's
    // KeyInfo read decapsulates it) names the mechanism it came from; the core
    // takes the key for exactly that mechanism, never for another ciphertext
    // or parameter set, and never as an ordinary key beside a mechanism.
    use xml_sec::key_establishment::EstablishedEncapsulation;
    for size in [512, 768, 1024] {
        let (xml, private, ciphertext) = donor_hmac_encapsulation(size);
        let algorithm = private.algorithm();
        let policy = kem_verification(
            algorithm,
            xml_sec::policy::VerificationTrustMode::CryptographicOnly,
        );
        let secret = private.decapsulate(&ciphertext).unwrap();
        let key = xml_sec::xmldsig::HmacVerificationKey::new(secret.to_vec()).unwrap();
        let verify = |established: Option<EstablishedEncapsulation<'_>>| {
            let mut context = xml_sec::xmldsig::VerifyContext::new()
                .key(&key)
                .policy(policy.clone());
            if let Some(established) = established {
                context = context.established_encapsulation(established);
            }
            context.verify(&xml)
        };
        let result = verify(Some(EstablishedEncapsulation {
            algorithm,
            ciphertext: &ciphertext,
        }))
        .expect("the key of its own encapsulation");
        assert_eq!(
            result.status,
            xml_sec::xmldsig::DsigStatus::Valid,
            "ML-KEM-{size}"
        );
        assert_eq!(
            result.key_trust,
            xml_sec::xmldsig::KeyTrustEvidence::NotEstablished
        );
        let mut other = ciphertext.clone();
        other[0] ^= 1;
        let other_set = KeyEncapsulationAlgorithm::all()
            .into_iter()
            .find(|candidate| *candidate != algorithm)
            .unwrap();
        for established in [
            EstablishedEncapsulation {
                algorithm,
                ciphertext: &other,
            },
            EstablishedEncapsulation {
                algorithm: other_set,
                ciphertext: &ciphertext,
            },
        ] {
            let error = verify(Some(established)).unwrap_err().to_string();
            assert!(
                error.contains("belongs to another encapsulation"),
                "{error}"
            );
        }
        let error = verify(None).unwrap_err().to_string();
        assert!(error.contains("must be supplied together"), "{error}");
        let error = xml_sec::xmldsig::VerifyContext::new()
            .key(&key)
            .decapsulation_key(&private)
            .established_encapsulation(EstablishedEncapsulation {
                algorithm,
                ciphertext: &ciphertext,
            })
            .policy(policy.clone())
            .verify(&xml)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("ambiguous verification key request"),
            "{error}"
        );
    }
}

#[test]
fn a_trusted_key_verification_takes_kem_hmac_only_by_policy() {
    // KEM/HMAC authenticates no sender, so a verification requiring a trusted
    // key refuses it by default, whether the core decapsulates or takes an
    // established key; the compatibility permission lets the recipient key
    // stand for trust, as libxmlsec1 takes it, still proving no sender.
    use xml_sec::key_establishment::EstablishedEncapsulation;
    use xml_sec::policy::KemSignatureTrust;
    let (xml, private, ciphertext) = donor_hmac_encapsulation(512);
    let algorithm = private.algorithm();
    let secret = private.decapsulate(&ciphertext).unwrap();
    let key = xml_sec::xmldsig::HmacVerificationKey::new(secret.to_vec()).unwrap();
    let established = EstablishedEncapsulation {
        algorithm,
        ciphertext: &ciphertext,
    };
    let mut policy = kem_verification(
        algorithm,
        xml_sec::policy::VerificationTrustMode::RequireTrustedKey,
    );
    for trust in [
        KemSignatureTrust::RequireCryptographicOnly,
        KemSignatureTrust::AcceptRecipientKey,
    ] {
        policy.key_establishment.kem_signature_trust = trust;
        let outcomes = [
            xml_sec::xmldsig::VerifyContext::new()
                .decapsulation_key(&private)
                .policy(policy.clone())
                .verify(&xml),
            xml_sec::xmldsig::VerifyContext::new()
                .key(&key)
                .established_encapsulation(established)
                .policy(policy.clone())
                .verify(&xml),
        ];
        for outcome in outcomes {
            match trust {
                KemSignatureTrust::RequireCryptographicOnly => {
                    let error = outcome.unwrap_err().to_string();
                    assert!(
                        error.contains("does not authenticate sender identity"),
                        "{error}"
                    );
                }
                KemSignatureTrust::AcceptRecipientKey => {
                    let result = outcome.unwrap();
                    assert_eq!(result.status, xml_sec::xmldsig::DsigStatus::Valid);
                    assert_eq!(
                        result.key_trust,
                        xml_sec::xmldsig::KeyTrustEvidence::NotEstablished
                    );
                }
            }
        }
    }
}

#[test]
fn an_established_key_signs_only_its_own_template_mechanism() {
    // A caller that encapsulated and wrote the ciphertext itself (as the C
    // library's KeyInfo write does) signs with the secret; the core signs only
    // a template carrying exactly that ciphertext, and the recipient verifies.
    use xml_sec::key_establishment::EstablishedEncapsulation;
    use xml_sec::provider::KeyEncapsulationKey as _;
    let template = std::fs::read_to_string(fixture_path(
        "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.tmpl",
    ))
    .unwrap();
    let private =
        RustCryptoMlKemPrivateKey::from_pkcs8_der(&fixture("ml-kem-512-key.der")).unwrap();
    let algorithm = private.algorithm();
    let encapsulated = private
        .public_key()
        .encapsulate_with_provider(xml_sec::provider::default_provider())
        .unwrap();
    let filled = template.replace(
        "<enc:CipherValue/>",
        &format!(
            "<enc:CipherValue>{}</enc:CipherValue>",
            structured_base64::STANDARD
                .encode(&encapsulated.ciphertext)
                .expect("test encoding")
        ),
    );
    let mut signing = xml_sec::policy::SigningPolicy::default();
    signing
        .key_establishment
        .encapsulation_algorithms
        .insert(algorithm);
    let key = xml_sec::xmldsig::HmacSigningKey::new(encapsulated.shared_secret.to_vec()).unwrap();
    let sign = |template: &str, ciphertext: &[u8]| {
        xml_sec::xmldsig::SignContext::new(&key)
            .policy(signing.clone())
            .established_encapsulation(EstablishedEncapsulation {
                algorithm,
                ciphertext,
            })
            .sign_template(template)
    };
    let signed = sign(&filled, &encapsulated.ciphertext).unwrap().output;
    let result = xml_sec::xmldsig::VerifyContext::new()
        .decapsulation_key(&private)
        .policy(kem_verification(
            algorithm,
            xml_sec::policy::VerificationTrustMode::CryptographicOnly,
        ))
        .verify(&signed)
        .unwrap();
    assert_eq!(result.status, xml_sec::xmldsig::DsigStatus::Valid);
    let mut other = encapsulated.ciphertext.clone();
    other[0] ^= 1;
    // Another ciphertext, or a template whose ciphertext was never written.
    for (template, ciphertext) in [
        (&filled, &other[..]),
        (&template, &encapsulated.ciphertext[..]),
    ] {
        let error = sign(template, ciphertext).unwrap_err().to_string();
        assert!(
            error.contains("belongs to another encapsulation"),
            "{error}"
        );
    }
}

#[test]
fn pinned_kem_recipient_ignores_unrelated_key_hints() {
    // Unsigned lookup hints cannot invalidate verification with a pinned
    // recipient; the actual encapsulation mechanism must still be validated.
    let xml = std::fs::read_to_string(fixture_path(
        "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.xml",
    ))
    .unwrap();
    let key = RustCryptoMlKemPrivateKey::from_pkcs8_der(&fixture("ml-kem-512-key.der")).unwrap();
    let document = xml_sec::Document::parse(&xml).unwrap();
    let info = document
        .root_element()
        .children()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo")))
        .unwrap();
    let original = &xml[info.range()];
    let mut policy = xml_sec::policy::VerificationPolicy::default();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(key.algorithm());
    policy.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
    for hint in [
        "<DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">not-base64!</DEREncodedKeyValue>",
        "<KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#missing\"/>",
    ] {
        let input = xml.replacen("<KeyInfo>", &format!("<KeyInfo>{hint}"), 1);
        let result = xml_sec::xmldsig::VerifyContext::new()
            .decapsulation_key(&key)
            .policy(policy.clone())
            .verify(&input)
            .expect(hint);
        assert_eq!(result.status, xml_sec::xmldsig::DsigStatus::Valid);
        let target = original.replacen(
            "<KeyInfo>",
            &format!(
                "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"recipient\">{hint}"
            ),
            1,
        );
        for uri in ["#recipient", "https://example.test/recipient.xml"] {
            let reference = format!(
                "<KeyInfo><KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"{uri}\"/></KeyInfo>"
            );
            let signed = xml.replacen(original, &reference, 1);
            let resources = std::collections::BTreeMap::from([(
                "https://example.test/recipient.xml".to_owned(),
                target.as_bytes().to_vec(),
            )]);
            let mut referenced_policy = policy.clone();
            referenced_policy.uris.key_info_references = xml_sec::xmldsig::UriTypeSet::ALL;
            let input = if uri.starts_with('#') {
                format!(
                    "<root>{}{target}</root>",
                    signed.trim_start_matches("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
                )
            } else {
                signed
            };
            let result = xml_sec::xmldsig::VerifyContext::new()
                .decapsulation_key(&key)
                .policy(referenced_policy)
                .external_resources(&resources)
                .verify(&input)
                .expect(hint);
            assert_eq!(result.status, xml_sec::xmldsig::DsigStatus::Valid, "{uri}");
        }
    }
}

const XML_DECLARATION: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

/// The ML-KEM HMAC fixture, the range of its direct `KeyInfo`, and that
/// `KeyInfo` re-rooted as a standalone element with `Id="recipient"`.
fn kem_reference_fixture() -> (String, std::ops::Range<usize>, String) {
    let xml = std::fs::read_to_string(fixture_path(
        "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.xml",
    ))
    .unwrap();
    let range = xml_sec::Document::parse(&xml)
        .unwrap()
        .root_element()
        .children()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo")))
        .unwrap()
        .range();
    let target = xml[range.clone()].replacen(
        "<KeyInfo>",
        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"recipient\">",
        1,
    );
    (xml, range, target)
}

fn key_info_reference(uri: &str) -> String {
    format!(
        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"{uri}\"/></KeyInfo>"
    )
}

fn verify_with_kem(
    key: &RustCryptoMlKemPrivateKey,
    input: &str,
    policy: xml_sec::policy::VerificationPolicy,
) -> Result<xml_sec::xmldsig::DsigStatus, String> {
    xml_sec::xmldsig::VerifyContext::new()
        .decapsulation_key(key)
        .policy(policy)
        .verify(input)
        .map(|result| result.status)
        .map_err(|error| error.to_string())
}

/// CLI metadata must discover the same referenced mechanism as the core,
/// and select the recipient's name rather than the outer `KeyInfo`'s hints.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn cli_verifies_referenced_kem_recipient(document: &str) {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("referenced.xml");
    std::fs::write(&input, document).unwrap();
    let private = fixture_path("xmldsig/keys/ml-kem/ml-kem-512-key.der");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["verify", "--insecure", "--pkcs8-der:unrelated"])
        .arg(&private)
        .arg("--pkcs8-der:TestKeyName-ml-kem-512")
        .arg(&private)
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Same-document references obey the source, cycle, ambiguity and depth gates.
fn check_same_document_key_info_references(
    key: &RustCryptoMlKemPrivateKey,
    policy: &xml_sec::policy::VerificationPolicy,
    xml: &str,
    original: &str,
    target: &str,
) {
    let signed = xml.replacen(original, &key_info_reference("#recipient"), 1);
    let same_document = format!(
        "<root>{}{target}</root>",
        signed.trim_start_matches(XML_DECLARATION)
    );
    assert_eq!(
        verify_with_kem(key, &same_document, policy.clone()).unwrap(),
        xml_sec::xmldsig::DsigStatus::Valid
    );
    #[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
    cli_verifies_referenced_kem_recipient(&same_document);
    let mut denied = policy.clone();
    denied
        .key_sources
        .remove(xml_sec::policy::KeySourceKind::KeyInfoReference);
    assert!(verify_with_kem(key, &same_document, denied).is_err());
    let cyclic = same_document.replacen(
        target,
        &key_info_reference("#recipient").replacen("<KeyInfo ", "<KeyInfo Id=\"recipient\" ", 1),
        1,
    );
    assert!(
        verify_with_kem(key, &cyclic, policy.clone())
            .unwrap_err()
            .contains("cycle")
    );
    // The reference joins the signature's own KeyInfo, which closes last; the
    // recipient KeyInfo inside the EncryptedKey closes earlier.
    let close = original.rfind("</KeyInfo>").unwrap();
    let two_mechanisms = format!(
        "{}<KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#recipient\"/>{}",
        &original[..close],
        &original[close..]
    );
    let ambiguous = format!(
        "<root>{}{target}</root>",
        xml.trim_start_matches(XML_DECLARATION)
            .replacen(original, &two_mechanisms, 1)
    );
    assert!(
        verify_with_kem(key, &ambiguous, policy.clone())
            .unwrap_err()
            .contains("multiple encapsulation")
    );
    let intermediate =
        key_info_reference("#recipient").replacen("<KeyInfo ", "<KeyInfo Id=\"intermediate\" ", 1);
    let nested = same_document
        .replacen("URI=\"#recipient\"", "URI=\"#intermediate\"", 1)
        .replace("</root>", &format!("{intermediate}</root>"));
    assert_eq!(
        verify_with_kem(key, &nested, policy.clone()).unwrap(),
        xml_sec::xmldsig::DsigStatus::Valid
    );
    let mut shallow = policy.clone();
    shallow.resources.max_key_info_reference_depth = 1;
    assert!(verify_with_kem(key, &nested, shallow).is_err());
}

#[test]
fn hmac_encapsulation_resolves_key_info_references() {
    // Moving unsigned KeyInfo must not alter signature verification; references
    // still obey the existing depth, cycle, source and URI policy gates.
    let (xml, range, target) = kem_reference_fixture();
    let original = &xml[range];
    let key = RustCryptoMlKemPrivateKey::from_pkcs8_der(&fixture("ml-kem-512-key.der")).unwrap();
    let mut policy = xml_sec::policy::VerificationPolicy::default();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(key.algorithm());
    policy.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
    check_same_document_key_info_references(&key, &policy, &xml, original, &target);
    check_external_key_info_reference(&key, policy, &xml, original, target);
}

/// External references need an explicit URI class and are discoverable by
/// pinned-key preflight only within the original document context.
fn check_external_key_info_reference(
    key: &RustCryptoMlKemPrivateKey,
    mut policy: xml_sec::policy::VerificationPolicy,
    xml: &str,
    original: &str,
    target: String,
) {
    let external = xml.replacen(
        original,
        &key_info_reference("https://example.test/recipient.xml"),
        1,
    );
    let resources = std::collections::BTreeMap::from([(
        "https://example.test/recipient.xml".to_owned(),
        target.into_bytes(),
    )]);
    assert!(
        xml_sec::xmldsig::VerifyContext::new()
            .decapsulation_key(key)
            .external_resources(&resources)
            .policy(policy.clone())
            .verify(&external)
            .unwrap_err()
            .to_string()
            .contains("URI class")
    );
    policy.uris.key_info_references = xml_sec::xmldsig::UriTypeSet::ALL;
    // Pinned-key preflight must discover permitted external mechanisms rather
    // than report them absent. This metadata API cannot export foreign DOM IDs.
    let document = xml_sec::Document::parse(&external).unwrap();
    let inspect = |policy: &xml_sec::policy::VerificationPolicy| {
        let resolver = xml_sec::xmldsig::uri::UriReferenceResolver::new(&document)
            .with_external_resources(&resources);
        let key_info = document
            .root_element()
            .children()
            .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo")))
            .unwrap();
        xml_sec::xmldsig::inspect_pinned_verification_key_info(
            key_info,
            resolver,
            policy,
            &RustCryptoProvider,
            xml_sec::XmlBackend::default(),
        )
    };
    assert!(
        inspect(&policy)
            .err()
            .expect("external mechanism is not absent")
            .to_string()
            .contains("original document context")
    );
    for resources in [
        xml_sec::policy::ResourcePolicy {
            max_key_info_reference_depth: 0,
            ..policy.resources.clone()
        },
        xml_sec::policy::ResourcePolicy {
            max_xml_parse_work_bytes: 0,
            ..policy.resources.clone()
        },
    ] {
        let mut bounded = policy.clone();
        bounded.resources = resources;
        assert!(inspect(&bounded).is_err());
    }
    let mut denied = policy.clone();
    denied.uris.key_info_references = xml_sec::xmldsig::UriTypeSet::SAME_DOCUMENT;
    assert!(inspect(&denied).unwrap().is_none());
    assert_eq!(
        xml_sec::xmldsig::VerifyContext::new()
            .decapsulation_key(key)
            .external_resources(&resources)
            .policy(policy)
            .verify(&external)
            .unwrap()
            .status,
        xml_sec::xmldsig::DsigStatus::Valid
    );
}

/// An indirect operation instruction is not an ignorable key hint, even
/// when the caller supplies an ordinary RSA signing key.
fn check_ordinary_signer_rejects_referenced_mechanism(
    input: &str,
    target: &str,
    policy: &xml_sec::policy::SigningPolicy,
) {
    let ordinary = xml_sec::xmldsig::RsaSigningKey::from_pkcs8_pem(include_str!(
        "../../../tests/fixtures/keys/rsa/rsa-2048-key.pem"
    ))
    .unwrap();
    let rsa_input = input.replace(
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    );
    assert!(
        xml_sec::xmldsig::SignContext::new(&ordinary)
            .policy(policy.clone())
            .sign_template(&rsa_input)
            .is_err()
    );
    // External references carry the same operation instruction as local ones.
    let external = rsa_input.replace(
        "URI=\"#recipient\"",
        "URI=\"https://example.test/recipient.xml\"",
    );
    let mut resources = std::collections::BTreeMap::from([(
        "https://example.test/recipient.xml".to_owned(),
        target.as_bytes().to_vec(),
    )]);
    let mut external_policy = policy.clone();
    external_policy.uris.key_info_references = xml_sec::xmldsig::UriTypeSet::ALL;
    let error = xml_sec::xmldsig::SignContext::new(&ordinary)
        .policy(external_policy.clone())
        .external_resources(&resources)
        .sign_template(&external)
        .unwrap_err();
    assert!(
        error.to_string().contains("must be supplied together"),
        "{error}"
    );
    // Relative external chains and a selected fragment retain resource bases.
    resources.insert("https://example.test/entry.xml".to_owned(),
        b"<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"recipient.xml#recipient\"/></KeyInfo>".to_vec());
    let chained = external.replace(
        "https://example.test/recipient.xml",
        "https://example.test/entry.xml",
    );
    assert!(
        xml_sec::xmldsig::SignContext::new(&ordinary)
            .policy(external_policy.clone())
            .external_resources(&resources)
            .sign_template(&chained)
            .unwrap_err()
            .to_string()
            .contains("must be supplied together")
    );
    let mut bounded = external_policy.clone();
    bounded.resources.max_key_info_reference_depth = 1;
    assert!(
        xml_sec::xmldsig::SignContext::new(&ordinary)
            .policy(bounded)
            .external_resources(&resources)
            .sign_template(&chained)
            .is_err()
    );
    let mut bounded = external_policy.clone();
    bounded.resources.max_xml_base_resolution_bytes = 0;
    assert!(matches!(
        xml_sec::xmldsig::SignContext::new(&ordinary)
            .policy(bounded)
            .external_resources(&resources)
            .sign_template(&external),
        Err(xml_sec::xmldsig::SigningError::Policy(_))
    ));
    // An ordinary hint must not force decoding an unrelated malformed SPKI.
    resources.insert("https://example.test/recipient.xml".to_owned(),
        b"<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">not-base64</DEREncodedKeyValue></KeyInfo>".to_vec());
    assert!(
        xml_sec::xmldsig::SignContext::new(&ordinary)
            .policy(external_policy.clone())
            .external_resources(&resources)
            .sign_template(&external)
            .is_ok()
    );
    // A cycle in unused hints terminates without reparsing until the depth cap.
    resources.insert("https://example.test/recipient.xml".to_owned(),
        b"<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"recipient.xml\"/></KeyInfo>".to_vec());
    assert!(
        xml_sec::xmldsig::SignContext::new(&ordinary)
            .policy(external_policy)
            .external_resources(&resources)
            .sign_template(&external)
            .is_ok()
    );
}

/// The shared traversal rejects cycles and competing mechanisms instead of
/// picking a lexical winner or invoking the provider on ambiguous metadata.
fn check_encapsulation_signing_rejects_ambiguity(
    public: &RustCryptoMlKemPublicKey,
    policy: &xml_sec::policy::SigningPolicy,
    input: &str,
    target: &str,
) {
    let cycle = input.replace(target,
        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"recipient\"><KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#recipient\"/></KeyInfo>");
    assert!(
        xml_sec::xmldsig::SignContext::new_encapsulation(public)
            .policy(policy.clone())
            .sign_template(&cycle)
            .unwrap_err()
            .to_string()
            .contains("cycle")
    );
    let duplicate = input.replace("</root>", &format!("{}</root>", target.replace("Id=\"recipient\"", "Id=\"other\"")))
        .replacen("URI=\"#recipient\"/>", "URI=\"#recipient\"/><KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#other\"/>", 1);
    assert!(
        xml_sec::xmldsig::SignContext::new_encapsulation(public)
            .policy(policy.clone())
            .sign_template(&duplicate)
            .unwrap_err()
            .to_string()
            .contains("multiple encapsulation")
    );
}

/// The CLI signs the same referenced template through its metadata path.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn cli_signs_referenced_kem_template(input: &str) {
    let directory = tempfile::tempdir().unwrap();
    let template = directory.path().join("template.xml");
    let output_path = directory.path().join("signed.xml");
    std::fs::write(&template, input).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["sign", "--pubkey-pem:TestKeyName-ml-kem-512"])
        .arg(fixture_path("xmldsig/keys/ml-kem/ml-kem-512-pubkey.pem"))
        .arg("--output")
        .arg(&output_path)
        .arg(&template)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn signing_resolves_referenced_encapsulation_target() {
    // Signing must update the original referenced CipherValue before hashing,
    // not insert a duplicate mechanism into the signature's direct KeyInfo.
    let (xml, range, target) = kem_reference_fixture();
    let referenced = xml.replacen(&xml[range], "<KeyInfo><KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#recipient\"/></KeyInfo>", 1);
    let input = format!(
        "<root>{}{target}</root>",
        referenced.trim_start_matches(XML_DECLARATION)
    );
    let key = RustCryptoMlKemPrivateKey::from_pkcs8_der(&fixture("ml-kem-512-key.der")).unwrap();
    let public = key.public_key();
    let mut policy = xml_sec::policy::SigningPolicy::default();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(key.algorithm());
    check_ordinary_signer_rejects_referenced_mechanism(&input, &target, &policy);
    let signed = xml_sec::xmldsig::SignContext::new_encapsulation(&public)
        .policy(policy.clone())
        .sign_template(&input)
        .unwrap()
        .output;
    check_encapsulation_signing_rejects_ambiguity(&public, &policy, &input, &target);
    assert_ne!(signed, input);
    assert!(signed.contains("URI=\"#recipient\""));
    let mut verification = xml_sec::policy::VerificationPolicy::default();
    verification
        .key_establishment
        .encapsulation_algorithms
        .insert(key.algorithm());
    verification.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
    assert_eq!(
        xml_sec::xmldsig::VerifyContext::new()
            .decapsulation_key(&key)
            .policy(verification)
            .verify(&signed)
            .unwrap()
            .status,
        xml_sec::xmldsig::DsigStatus::Valid
    );
    #[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
    cli_signs_referenced_kem_template(&input);
    policy.resources.max_key_info_reference_depth = 0;
    assert!(
        xml_sec::xmldsig::SignContext::new_encapsulation(&public)
            .policy(policy)
            .sign_template(&input)
            .is_err()
    );
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_verify_selects_named_kem_recipient() {
    // Multiple explicit private keys retain document KeyName selection unless
    // lax search was explicitly requested; private options are still key sources.
    let key = fixture_path("xmldsig/keys/ml-kem/ml-kem-512-key.der");
    let xml =
        fixture_path("xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.xml");
    let run = |name: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
            .args(["verify", "--insecure", "--pkcs8-der:unrelated"])
            .arg(&key)
            .arg(format!("--pkcs8-der:{name}"))
            .arg(&key)
            .arg(&xml)
            .output()
            .unwrap()
    };
    let output = run("TestKeyName-ml-kem-512");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !run("also-unrelated").status.success(),
        "missing named recipient must not select an arbitrary key"
    );
}

#[test]
fn inventory_accepts_recipient_material_not_signature_keys() {
    // ML-KEM material authorizes key establishment, never signature generation.
    let resources = xml_sec::policy::ResourcePolicy::default();
    for size in [512, 768, 1024] {
        // Standalone PKCS#8 imports enforce the same exact recipient usage as
        // PKCS#12 imports, without leaving a partially inserted candidate.
        for usages in [
            xml_sec::key_manager::KeyUsages::VERIFY,
            xml_sec::key_manager::KeyUsages::ENCRYPT,
            xml_sec::key_manager::KeyUsages::DECRYPT.union(xml_sec::key_manager::KeyUsages::VERIFY),
        ] {
            let mut rejected = xml_sec::key_manager::KeyInventory::default();
            assert!(
                rejected
                    .add_private_der(
                        "recipient".into(),
                        &fixture(&format!("ml-kem-{size}-key.der")),
                        None,
                        usages,
                        &resources,
                    )
                    .is_err()
            );
            assert!(rejected.private_keys().is_empty());
        }
        let mut inventory = xml_sec::key_manager::KeyInventory::default();
        inventory
            .add_private_der(
                "recipient".into(),
                &fixture(&format!("ml-kem-{size}-key.der")),
                None,
                xml_sec::key_manager::KeyUsages::DECRYPT,
                &resources,
            )
            .unwrap();
        inventory
            .add_public_der_with_usages(
                "sender".into(),
                fixture(&format!("ml-kem-{size}-pubkey.der")),
                xml_sec::key_manager::KeyUsages::ENCRYPT,
                &resources,
            )
            .unwrap();
        assert!(
            inventory
                .signing_key(
                    "recipient",
                    xml_sec::xmldsig::SignatureAlgorithm::HmacSha256,
                    &xml_sec::policy::SigningPolicy::default()
                )
                .is_err()
        );
        #[cfg(feature = "xmlenc")]
        {
            let mut policy = xml_sec::policy::DecryptionPolicy::default();
            policy
                .key_establishment
                .encapsulation_algorithms
                .insert(match size {
                    512 => KeyEncapsulationAlgorithm::MlKem512,
                    768 => KeyEncapsulationAlgorithm::MlKem768,
                    _ => KeyEncapsulationAlgorithm::MlKem1024,
                });
            // Inventory selection must dispatch by key identity, not assume RSA.
            inventory.decryption_resolver("recipient", &policy).unwrap();
        }
    }
}

#[test]
fn hmac_templates_establish_fresh_keys_and_obey_policy() {
    // Complete signing/verification must populate CipherValue before reference
    // digests. Reusing a template creates fresh ciphertext, not a reused secret.
    for size in [512, 768, 1024] {
        let template = std::fs::read_to_string(fixture_path(&format!(
            "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-{size}.tmpl"
        )))
        .unwrap();
        let private =
            RustCryptoMlKemPrivateKey::from_pkcs8_der(&fixture(&format!("ml-kem-{size}-key.der")))
                .unwrap();
        let public = private.public_key();
        let denied =
            xml_sec::xmldsig::SignContext::new_encapsulation(&public).sign_template(&template);
        assert!(denied.is_err(), "experimental KEM is denied by default");
        let mut signing = xml_sec::policy::SigningPolicy::default();
        signing
            .key_establishment
            .encapsulation_algorithms
            .insert(private.algorithm());
        let context =
            xml_sec::xmldsig::SignContext::new_encapsulation(&public).policy(signing.clone());
        let first = context.sign_template(&template).unwrap().output;
        let second = context.sign_template(&template).unwrap().output;
        assert_ne!(first, second);
        let mut verification = xml_sec::policy::VerificationPolicy {
            key_establishment: signing.key_establishment.clone(),
            ..xml_sec::policy::VerificationPolicy::default()
        };
        verification.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
        for signed in [first, second] {
            let result = xml_sec::xmldsig::VerifyContext::new()
                .decapsulation_key(&private)
                .policy(verification.clone())
                .verify(&signed)
                .unwrap();
            assert_eq!(result.status, xml_sec::xmldsig::DsigStatus::Valid);
            assert_eq!(
                result.key_trust,
                xml_sec::xmldsig::KeyTrustEvidence::NotEstablished
            );
        }
        signing.key_establishment.max_encapsulation_operations = 0;
        assert!(
            xml_sec::xmldsig::SignContext::new_encapsulation(&public)
                .policy(signing)
                .sign_template(&template)
                .is_err()
        );
    }
}

#[test]
fn ordinary_hmac_cannot_ignore_an_encapsulation_template() {
    // A raw key must not turn an unexecuted KEM instruction into valid output.
    let template = std::fs::read_to_string(fixture_path(
        "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.tmpl",
    ))
    .unwrap();
    let key = xml_sec::xmldsig::HmacSigningKey::new(vec![7; 32]).unwrap();
    assert!(
        xml_sec::xmldsig::SignContext::new(&key)
            .sign_template(&template)
            .is_err()
    );
}

#[test]
fn pinned_hmac_rejects_referenced_encapsulation() {
    // Unsigned lookup indirection must not hide an instruction from pinned keys.
    let template = std::fs::read_to_string(fixture_path(
        "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.tmpl",
    ))
    .unwrap();
    let document = xml_sec::Document::parse(&template).unwrap();
    let info = document
        .root_element()
        .children()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo")))
        .unwrap();
    let ordinary = template.replacen(&template[info.range()], "<KeyInfo/>", 1);
    let key = xml_sec::xmldsig::HmacSigningKey::new(vec![7; 32]).unwrap();
    let signed = xml_sec::xmldsig::SignContext::new(&key)
        .sign_template(&ordinary)
        .unwrap()
        .output;
    let verification = xml_sec::policy::VerificationPolicy {
        key_trust: xml_sec::policy::KeyTrustPolicy {
            mode: xml_sec::policy::VerificationTrustMode::CryptographicOnly,
            ..Default::default()
        },
        ..Default::default()
    };
    let verifying_key = xml_sec::xmldsig::HmacVerificationKey::new(vec![7; 32]).unwrap();
    assert_eq!(
        xml_sec::xmldsig::VerifyContext::new()
            .key(&verifying_key)
            .policy(verification.clone())
            .verify(&signed)
            .unwrap()
            .status,
        xml_sec::xmldsig::DsigStatus::Valid
    );
    let indirect = signed.replace("<KeyInfo/>", "<KeyInfo><KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#recipient\"/></KeyInfo>");
    let no_mechanism = format!(
        "<root>{}<d:KeyInfo xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"recipient\"/></root>",
        indirect.trim_start_matches("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
    );
    assert_eq!(
        xml_sec::xmldsig::VerifyContext::new()
            .key(&verifying_key)
            .policy(verification.clone())
            .verify(&no_mechanism)
            .unwrap()
            .status,
        xml_sec::xmldsig::DsigStatus::Valid
    );
    // An ML-KEM EncryptedKey without CipherData is a mechanism that cannot be
    // executed, so it is refused rather than passed over.
    let broken_mechanism = format!(
        "<x:EncryptedKey xmlns:x=\"http://www.w3.org/2001/04/xmlenc#\"><x:EncryptionMethod Algorithm=\"{}\"/></x:EncryptedKey>",
        xml_sec::provider::KeyEncapsulationAlgorithm::MlKem512.uri()
    );
    let indirect = format!(
        "<root>{}<d:KeyInfo xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"recipient\">{broken_mechanism}</d:KeyInfo></root>",
        indirect.trim_start_matches("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"),
    );
    assert!(
        xml_sec::xmldsig::VerifyContext::new()
            .key(&verifying_key)
            .policy(verification.clone())
            .verify(&indirect)
            .is_err(),
        "a pinned key cannot bypass referenced mechanisms"
    );
    // Caller-supplied external resources use the same gate and shared budgets.
    let external = signed.replace("<KeyInfo/>", "<KeyInfo><KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"https://example.test/recipient.xml\"/></KeyInfo>");
    let resources = std::collections::BTreeMap::from([(
        "https://example.test/recipient.xml".to_owned(),
        format!("<d:KeyInfo xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\">{broken_mechanism}</d:KeyInfo>").into_bytes(),
    )]);
    let mut permitted = verification;
    permitted.uris.key_info_references = xml_sec::xmldsig::UriTypeSet::ALL;
    assert!(
        xml_sec::xmldsig::VerifyContext::new()
            .key(&verifying_key)
            .policy(permitted)
            .external_resources(&resources)
            .verify(&external)
            .unwrap_err()
            .to_string()
            .contains("must be supplied together")
    );
}

#[test]
fn ordinary_hmac_ignores_unconsumed_key_hints() {
    // An explicit HMAC key consumes no lookup hints, including malformed DER.
    let template = std::fs::read_to_string(fixture_path(
        "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.tmpl",
    ))
    .unwrap();
    let document = xml_sec::Document::parse(&template).unwrap();
    let info = document
        .root_element()
        .children()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo")))
        .unwrap();
    let key = xml_sec::xmldsig::HmacSigningKey::new(vec![7; 32]).unwrap();
    for hint in [
        "<DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">not-base64!</DEREncodedKeyValue>",
        "<KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#missing\"/>",
        "<KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"https://example.invalid/key.xml\"/>",
    ] {
        let ordinary = template.replacen(
            &template[info.range()],
            &format!("<KeyInfo>{hint}</KeyInfo>"),
            1,
        );
        xml_sec::xmldsig::SignContext::new(&key)
            .sign_template(&ordinary)
            .expect("unused lookup hints cannot abort explicit-key signing");
    }
}

#[test]
fn signing_reserves_complete_kem_output_before_crypto() {
    // Predictable secret-copy, base64 and document-size failures must occur
    // before the provider invokes the recipient's encapsulation primitive.
    struct CountedKey {
        calls: std::sync::atomic::AtomicUsize,
    }
    impl xml_sec::provider::KeyEncapsulationKey for CountedKey {
        fn algorithm(&self) -> KeyEncapsulationAlgorithm {
            KeyEncapsulationAlgorithm::MlKem512
        }
        fn encapsulate_with_provider(
            &self,
            _: &dyn CryptoProvider,
        ) -> Result<xml_sec::provider::EncapsulatedKey, xml_sec::provider::ProviderError> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(xml_sec::provider::ProviderError::Random(
                "unexpected primitive execution".into(),
            ))
        }
    }
    let template = std::fs::read_to_string(fixture_path(
        "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.tmpl",
    ))
    .unwrap();
    let key = CountedKey {
        calls: std::sync::atomic::AtomicUsize::new(0),
    };
    for (owned, document_limit) in [
        (768, usize::MAX),
        (800, usize::MAX),
        (1823, usize::MAX),
        (1824, template.len()),
    ] {
        let mut policy = xml_sec::policy::SigningPolicy::default();
        policy
            .key_establishment
            .encapsulation_algorithms
            .insert(KeyEncapsulationAlgorithm::MlKem512);
        policy.key_establishment.max_owned_bytes = owned;
        if document_limit != usize::MAX {
            policy.resources.max_xml_document_bytes = document_limit;
        }
        assert!(
            xml_sec::xmldsig::SignContext::new_encapsulation(&key)
                .policy(policy)
                .sign_template(&template)
                .is_err()
        );
        assert_eq!(key.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
}

#[test]
fn mechanism_discovery_bounds_reference_work_without_decoding_hints() {
    // The presence probe shares URI normalization and rejects exhausted memory
    // before percent decoding; unused malformed/cyclic hints stay unconsumed.
    let mechanism = r#"<e:EncryptedKey><e:EncryptionMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-kem-512"/></e:EncryptedKey>"#;
    let xml = format!(
        r##"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:d="http://www.w3.org/2009/xmldsig11#" xmlns:e="http://www.w3.org/2001/04/xmlenc#"><ds:KeyInfo Id="entry"><d:DEREncodedKeyValue>not-base64!</d:DEREncodedKeyValue><d:KeyInfoReference URI="#missing"/><d:KeyInfoReference URI="#entry"/><d:KeyInfoReference URI="#%74arget"/></ds:KeyInfo><ds:KeyInfo Id="target">{mechanism}</ds:KeyInfo></root>"##
    );
    let xml = xml.as_str();
    let document = xml_sec::Document::parse(xml).unwrap();
    let resolver = xml_sec::xmldsig::uri::UriReferenceResolver::new(&document);
    let entry = resolver.node_for_id("entry").unwrap();
    let resources = xml_sec::policy::ResourcePolicy::default();
    assert!(
        xml_sec::xmldsig::has_same_document_encapsulation(entry, &resolver, &resources).unwrap()
    );
    for bounded in [
        xml_sec::policy::ResourcePolicy {
            max_key_candidates: 0,
            ..resources.clone()
        },
        xml_sec::policy::ResourcePolicy {
            max_key_info_reference_depth: 0,
            ..resources.clone()
        },
        xml_sec::policy::ResourcePolicy {
            max_node_set_cumulative_owned_string_bytes: 0,
            ..resources.clone()
        },
    ] {
        assert!(
            xml_sec::xmldsig::has_same_document_encapsulation(entry, &resolver, &bounded).is_err()
        );
    }
    // A key-wrap EncryptedKey in the same place is no ML-KEM mechanism.
    let without_mechanism = xml.replace("#ml-kem-512", "#kw-aes256").replace(
        "http://www.w3.org/2026/08/xmldsig-more#kw-aes256",
        "http://www.w3.org/2001/04/xmlenc#kw-aes256",
    );
    let document = xml_sec::Document::parse(&without_mechanism).unwrap();
    let resolver = xml_sec::xmldsig::uri::UriReferenceResolver::new(&document);
    assert!(
        !xml_sec::xmldsig::has_same_document_encapsulation(
            resolver.node_for_id("entry").unwrap(),
            &resolver,
            &resources,
        )
        .unwrap()
    );
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_rejects_inapplicable_key_options_before_key_io() {
    // A KEM template needs a recipient public key, not a signing private/raw
    // key. Report the option and command before touching the supplied path.
    let template =
        fixture_path("xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.tmpl");
    for option in ["hmac-key", "privkey-pem", "pkcs8-der"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
            .arg("sign")
            .arg(format!("--{option}"))
            .arg("missing-key-file")
            .arg(&template)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            format!(
                "Error: --{option} is inapplicable to sign with an ML-KEM EncryptedKey; supply a recipient public key\n"
            )
        );
    }
}

#[test]
fn multiple_signatures_share_the_encapsulation_allowance() {
    // A second Signature must not restart the operation-wide KEM allowance.
    let template = std::fs::read_to_string(fixture_path(
        "xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.tmpl",
    ))
    .unwrap();
    let element = &template[template.find("<Signature").unwrap()..];
    let xml = format!(
        "<root>{element}{}</root>",
        element.replace("object", "second")
    );
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem512, &[9; 64])
            .unwrap();
    let public = private.public_key();
    let mut signing = xml_sec::policy::SigningPolicy::default();
    signing
        .key_establishment
        .encapsulation_algorithms
        .insert(private.algorithm());
    let first = xml_sec::xmldsig::SignContext::new_encapsulation(&public)
        .policy(signing.clone())
        .signature_template_selection(xml_sec::xmldsig::SignatureTemplateSelection::FirstDescendant)
        .sign_template(&xml)
        .unwrap()
        .output;
    let signed = xml_sec::xmldsig::SignContext::new_encapsulation(&public)
        .policy(signing.clone())
        .sign_template(&first)
        .unwrap()
        .output;
    let document = xml_sec::XmlDocument::parse(&signed).unwrap();
    let mut policy = xml_sec::policy::VerificationPolicy {
        key_establishment: signing.key_establishment,
        ..xml_sec::policy::VerificationPolicy::default()
    };
    policy.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
    assert!(
        xml_sec::xmldsig::VerifyContext::new()
            .decapsulation_key(&private)
            .policy(policy.clone())
            .verify_all(&document)
            .unwrap()
            .all_valid()
    );
    policy.key_establishment.max_encapsulation_operations = 1;
    let evidence = xml_sec::xmldsig::VerifyContext::new()
        .decapsulation_key(&private)
        .policy(policy.clone())
        .verify_all(&document)
        .unwrap();
    assert!(!evidence.all_valid());
    assert_eq!(evidence.signatures().len(), 2);
    assert_eq!(
        evidence.signatures()[0].result().as_ref().unwrap().status,
        xml_sec::xmldsig::DsigStatus::Valid
    );
    assert!(
        evidence.signatures()[1]
            .result()
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("key encapsulation operations")
    );
    // Mechanism discovery must also share candidate accounting across signatures.
    policy.key_establishment.max_encapsulation_operations = 2;
    let parsed = xml_sec::Document::parse(&signed).unwrap();
    policy.resources.max_key_candidates = parsed
        .descendants()
        .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo")))
        .unwrap()
        .children()
        .filter(xml_sec::Node::is_element)
        .count();
    let evidence = xml_sec::xmldsig::VerifyContext::new()
        .decapsulation_key(&private)
        .policy(policy)
        .verify_all(&document)
        .unwrap();
    assert_eq!(
        evidence.signatures()[0].result().as_ref().unwrap().status,
        xml_sec::xmldsig::DsigStatus::Valid
    );
    assert!(matches!(
        evidence.signatures()[1].result(),
        Err(xml_sec::xmldsig::DsigError::Policy(
            xml_sec::policy::PolicyViolation::ResourceLimit { .. }
        ))
    ));
}

#[test]
fn hmac_builder_establishes_a_recipient_key() {
    // Builder and template entry points must use the same establishment path.
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem512, &[7; 64])
            .unwrap();
    let public = private.public_key();
    let mut policy = xml_sec::policy::SigningPolicy::default();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(private.algorithm());
    let builder = xml_sec::xmldsig::SignatureBuilder::new(
        xml_sec::c14n::C14nAlgorithm::new(xml_sec::c14n::C14nMode::Exclusive1_0, false),
        xml_sec::xmldsig::SignatureAlgorithm::HmacSha256,
    )
    .add_reference(
        xml_sec::xmldsig::ReferenceBuilder::new(xml_sec::xmldsig::DigestAlgorithm::Sha256)
            .uri("")
            .transform(xml_sec::xmldsig::Transform::Enveloped),
    );
    let signed = xml_sec::xmldsig::SignContext::new_encapsulation(&public)
        .policy(policy.clone())
        .sign_with_builder("<root>message</root>", &builder)
        .unwrap()
        .output;
    let mut verification = xml_sec::policy::VerificationPolicy {
        key_establishment: policy.key_establishment,
        ..xml_sec::policy::VerificationPolicy::default()
    };
    verification.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
    assert_eq!(
        xml_sec::xmldsig::VerifyContext::new()
            .decapsulation_key(&private)
            .policy(verification)
            .verify(&signed)
            .unwrap()
            .status,
        xml_sec::xmldsig::DsigStatus::Valid
    );
}

#[cfg(all(feature = "xmlenc", feature = "legacy-algorithms"))]
#[path = "../../../tests/common/xmlenc_ml_kem_corpus.rs"]
mod content_corpus;

#[cfg(all(feature = "xmlenc", feature = "legacy-algorithms"))]
#[test]
fn all_donor_content_encapsulation_ciphertexts_decrypt() {
    // The same runner feeds the complete XMLEnc inventory; retaining one
    // implementation prevents coverage and policy wiring from diverging.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    assert_eq!(content_corpus::execute(root).len(), 6);
}

#[cfg(feature = "xmlenc")]
#[test]
fn direct_kem_cbc_requires_external_authentication_permission() {
    // A KEM rejection secret can pass CBC padding. The safe default must
    // reject this composition even with a correct recipient and ciphertext.
    use xml_sec::xmlenc::DataEncryptionAlgorithm;
    let private =
        RustCryptoMlKemPrivateKey::from_pkcs8_der(&fixture("ml-kem-512-key.der")).unwrap();
    let resolver = xml_sec::xmlenc::EncapsulationDecryptor::new(&private);
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(private.algorithm());
    let xml = std::fs::read_to_string(fixture_path(
        "xmlenc/aleksey-xmlenc-01/enc-aes256-kt-ml-kem-512.xml",
    ))
    .unwrap();
    assert!(matches!(
        xml_sec::xmlenc::DecryptContext::new(&resolver)
            .policy(policy.clone())
            .decrypt_document(&xml, Some("ED")),
        Err(xml_sec::xmlenc::XmlEncError::Policy(_))
    ));
    for algorithm in [
        DataEncryptionAlgorithm::Aes128Cbc,
        DataEncryptionAlgorithm::Aes256Cbc,
        #[cfg(feature = "legacy-algorithms")]
        DataEncryptionAlgorithm::Aes192Cbc,
        #[cfg(feature = "legacy-algorithms")]
        DataEncryptionAlgorithm::TripleDesCbc,
    ] {
        let mut encryption = xml_sec::policy::EncryptionPolicy {
            data_algorithms: Some([algorithm].into()),
            key_establishment: xml_sec::policy::KeyEstablishmentPolicy {
                encapsulation_algorithms: [private.algorithm()].into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let builder = || {
            xml_sec::xmlenc::EncryptedDataBuilder::new(algorithm)
                .encapsulation_key(std::sync::Arc::new(private.public_key()))
        };
        assert!(matches!(
            builder()
                .policy(encryption.clone())
                .encrypt_binary(b"payload"),
            Err(xml_sec::xmlenc::XmlEncError::Policy(_))
        ));
        encryption.key_establishment.kem_content_authentication =
            xml_sec::policy::KemContentAuthentication::ExternalAuthenticated;
        let encrypted = builder()
            .policy(encryption)
            .encrypt_binary(b"payload")
            .unwrap();
        policy.data_algorithms = Some([algorithm].into());
        policy.key_establishment.kem_content_authentication =
            xml_sec::policy::KemContentAuthentication::RequireAuthenticatedCipher;
        assert!(matches!(
            xml_sec::xmlenc::DecryptContext::new(&resolver)
                .policy(policy.clone())
                .decrypt(&encrypted.encrypted_data_xml),
            Err(xml_sec::xmlenc::XmlEncError::Policy(_))
        ));
        policy.key_establishment.kem_content_authentication =
            xml_sec::policy::KemContentAuthentication::ExternalAuthenticated;
        let decrypted = xml_sec::xmlenc::DecryptContext::new(&resolver)
            .policy(policy.clone())
            .decrypt(&encrypted.encrypted_data_xml)
            .unwrap()
            .output;
        assert_eq!(
            decrypted,
            xml_sec::xmlenc::DecryptedContent::Bytes(b"payload".to_vec())
        );
    }
}

#[cfg(feature = "xmlenc")]
#[test]
fn encapsulation_candidate_budget_precedes_nested_der_decode() {
    // The mechanism and its embedded key share one ingestion allowance.
    // Malformed base64 proves exhaustion is detected before key decoding.
    let xml = std::fs::read_to_string(fixture_path(
        "xmlenc/aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512.xml",
    ))
    .unwrap()
    .replace(
        "<ds:KeyName>TestKeyName-ml-kem-512</ds:KeyName>",
        "<DEREncodedKeyValue xmlns=\"http://www.w3.org/2009/xmldsig11#\">!</DEREncodedKeyValue>",
    );
    let document = xml_sec::Document::parse(&xml).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name(("http://www.w3.org/2001/04/xmlenc#", "EncryptedData")))
        .unwrap();
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(KeyEncapsulationAlgorithm::MlKem512);
    policy.resources.max_key_candidates = 1;
    let error = xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &policy).unwrap_err();
    assert!(
        matches!(
            error,
            xml_sec::xmlenc::XmlEncError::Policy(xml_sec::policy::PolicyViolation::ResourceLimit {
                resource: "key candidates",
                maximum: 1,
                actual: 2
            })
        ),
        "{error}"
    );
    let key = RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem512, &[7; 64])
        .unwrap();
    let spki = key.public_key().to_spki_der().unwrap();
    let valid = xml.replace(
        ">!</DEREncodedKeyValue>",
        &format!(
            ">{}</DEREncodedKeyValue>",
            structured_base64::STANDARD
                .encode(spki.as_bytes())
                .expect("test encoding")
        ),
    );
    let document = xml_sec::Document::parse(&valid).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name(("http://www.w3.org/2001/04/xmlenc#", "EncryptedData")))
        .unwrap();
    policy.resources.max_key_candidates = 2;
    xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &policy).unwrap();
}

#[cfg(feature = "xmlenc")]
#[test]
fn decrypt_resolves_external_encapsulation_recipient() {
    // XMLDSig 1.1 §4.5.10: a permitted external reference must resolve to
    // KeyInfo, with the same resource and depth limits as local recipients.
    let xml = std::fs::read_to_string(fixture_path(
        "xmlenc/aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512.xml",
    ))
    .unwrap();
    let document = xml_sec::Document::parse(&xml).unwrap();
    let info = document
        .descendants()
        .find(|node| {
            node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo"))
                && node.parent().is_some_and(|parent| {
                    xml_sec::key_establishment::encapsulation_algorithm(parent).is_some()
                })
        })
        .unwrap();
    let recipient = &xml[info.range()];
    let input = xml.replacen(
        recipient,
        &prefixed_key_info_reference("https://example.test/recipient.xml"),
        1,
    );
    let target = recipient.replacen(
        "<ds:KeyInfo>",
        "<ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"recipient\">",
        1,
    );
    let private =
        RustCryptoMlKemPrivateKey::from_pkcs8_der(&fixture("ml-kem-512-key.der")).unwrap();
    let resolver = xml_sec::xmlenc::EncapsulationDecryptor::new(&private);
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(private.algorithm());
    let expected = xml_sec::xmlenc::DecryptContext::new(&resolver)
        .policy(policy.clone())
        .decrypt_document(&xml, Some("ED"))
        .unwrap()
        .output;
    let resources = std::collections::BTreeMap::from([(
        "https://example.test/recipient.xml".to_owned(),
        target.into_bytes(),
    )]);
    assert!(
        xml_sec::xmlenc::DecryptContext::new(&resolver)
            .policy(policy.clone())
            .external_resources(&resources)
            .decrypt_document(&input, Some("ED"))
            .is_err()
    );
    policy.uris.key_info_references = xml_sec::xmldsig::UriTypeSet::ALL;
    // RetrievalMethod permission is independent; it must not gate KeyInfoReference.
    policy.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::SAME_DOCUMENT;
    let check = ExternalRecipientCheck {
        resolver: &resolver,
        policy,
        input,
        expected,
    };
    assert_eq!(
        check.decrypt(&check.input, &resources).unwrap(),
        check.expected
    );
    check.selects_fragments_and_bounds_chains(resources);
}

#[cfg(feature = "xmlenc")]
fn prefixed_key_info_reference(uri: &str) -> String {
    format!(
        "<ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><KeyInfoReference xmlns=\"http://www.w3.org/2009/xmldsig11#\" URI=\"{uri}\"/></ds:KeyInfo>"
    )
}

/// An encrypted document whose recipient `KeyInfo` lives in an external resource.
#[cfg(feature = "xmlenc")]
struct ExternalRecipientCheck<'a> {
    resolver: &'a xml_sec::xmlenc::EncapsulationDecryptor<'a>,
    policy: xml_sec::policy::DecryptionPolicy,
    input: String,
    expected: String,
}

#[cfg(feature = "xmlenc")]
impl ExternalRecipientCheck<'_> {
    fn decrypt(
        &self,
        input: &str,
        resources: &std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Result<String, xml_sec::xmlenc::XmlEncError> {
        self.decrypt_with(input, self.policy.clone(), resources)
    }

    fn decrypt_with(
        &self,
        input: &str,
        policy: xml_sec::policy::DecryptionPolicy,
        resources: &std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Result<String, xml_sec::xmlenc::XmlEncError> {
        xml_sec::xmlenc::DecryptContext::new(self.resolver)
            .policy(policy)
            .external_resources(resources)
            .decrypt_document(input, Some("ED"))
            .map(|decrypted| decrypted.output)
    }

    /// Select the target, not the external document root; preserve ancestor
    /// context and reject ambiguous IDs before private-key dispatch.
    fn selects_fragments_and_bounds_chains(
        &self,
        mut resources: std::collections::BTreeMap<String, Vec<u8>>,
    ) {
        let input = &self.input;
        let expected = &self.expected;
        let fragment = input.replace("recipient.xml", "recipient.xml#recipient");
        assert_eq!(self.decrypt(&fragment, &resources).unwrap(), *expected);
        let target = String::from_utf8(
            resources
                .remove("https://example.test/recipient.xml")
                .unwrap(),
        )
        .unwrap();
        resources.insert(
            "https://example.test/recipient.xml".to_owned(),
            format!("<root>{target}</root>").into_bytes(),
        );
        assert_eq!(self.decrypt(&fragment, &resources).unwrap(), *expected);
        assert!(self.decrypt(input, &resources).is_err());
        resources.insert(
            "https://example.test/recipient.xml".to_owned(),
            format!("<root>{target}{target}</root>").into_bytes(),
        );
        assert!(self.decrypt(&fragment, &resources).is_err());
        resources.insert(
            "https://example.test/recipient.xml".to_owned(),
            target.into_bytes(),
        );
        resources.insert(
            "https://example.test/entry.xml".to_owned(),
            prefixed_key_info_reference("recipient.xml#recipient").into_bytes(),
        );
        let chained = input.replace("recipient.xml", "entry.xml");
        assert_eq!(self.decrypt(&chained, &resources).unwrap(), *expected);
        let mut bounded = self.policy.clone();
        bounded.resources.max_key_info_reference_depth = 1;
        assert!(self.decrypt_with(&chained, bounded, &resources).is_err());
        let mut bounded = self.policy.clone();
        bounded.resources.max_external_resource_bytes = 1;
        assert!(self.decrypt_with(input, bounded, &resources).is_err());
        assert!(
            self.decrypt(input, &std::collections::BTreeMap::new())
                .is_err()
        );
        resources.insert(
            "https://example.test/recipient.xml".to_owned(),
            b"<wrong/>".to_vec(),
        );
        assert!(self.decrypt(input, &resources).is_err());
        resources.insert(
            "https://example.test/recipient.xml".to_owned(),
            prefixed_key_info_reference("recipient.xml").into_bytes(),
        );
        assert!(
            self.decrypt(input, &resources)
                .unwrap_err()
                .to_string()
                .contains("cyclic")
        );
    }
}

/// Strict CLI selection must not confuse the content-key hint with the
/// independently named caller-supplied recipient private key.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn cli_decrypts_with_named_kem_recipient(size: u16, encrypted: &str) {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("encrypted.xml");
    let output = directory.path().join("decrypted.bin");
    std::fs::write(&input, encrypted).unwrap();
    let command = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["decrypt", "--pkcs8-der:recipient-key"])
        .arg(fixture_path(&format!(
            "xmldsig/keys/ml-kem/ml-kem-{size}-key.der"
        )))
        .arg("--output")
        .arg(&output)
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        command.status.success(),
        "{}",
        String::from_utf8_lossy(&command.stderr)
    );
    assert_eq!(std::fs::read(output).unwrap(), b"KEM content");
}

#[cfg(feature = "xmlenc")]
#[test]
fn encrypted_data_builder_round_trips_all_kem_parameter_sets() {
    // Public APIs must establish a CEK, emit a complete mechanism and recover
    // the original bytes, without test-side secret extraction or raw-key fallback.
    for size in [512, 768, 1024] {
        let private =
            RustCryptoMlKemPrivateKey::from_pkcs8_der(&fixture(&format!("ml-kem-{size}-key.der")))
                .unwrap();
        let mut policy = xml_sec::policy::EncryptionPolicy::default();
        policy
            .key_establishment
            .encapsulation_algorithms
            .insert(private.algorithm());
        let result = xml_sec::xmlenc::EncryptedDataBuilder::new(
            xml_sec::xmlenc::DataEncryptionAlgorithm::Aes256Gcm,
        )
        .encapsulation_key(std::sync::Arc::new(private.public_key()))
        .direct_key_name("content-key")
        .policy(policy.clone())
        .encrypt_binary(b"KEM content")
        .unwrap();
        let resolver = xml_sec::xmlenc::EncapsulationDecryptor::new(&private);
        let decrypt = xml_sec::policy::DecryptionPolicy {
            key_establishment: policy.key_establishment,
            ..xml_sec::policy::DecryptionPolicy::default()
        };
        let output = xml_sec::xmlenc::DecryptContext::new(&resolver)
            .policy(decrypt)
            .decrypt(&result.encrypted_data_xml)
            .unwrap()
            .output;
        assert_eq!(
            output,
            xml_sec::xmlenc::DecryptedContent::Bytes(b"KEM content".to_vec())
        );
        let document = xml_sec::Document::parse(&result.encrypted_data_xml).unwrap();
        let outer_info = document
            .root_element()
            .children()
            .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyInfo")))
            .unwrap();
        assert_eq!(
            outer_info
                .children()
                .find(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyName")))
                .unwrap()
                .text(),
            Some("content-key")
        );
        let mechanism = outer_info
            .children()
            .find(|node| xml_sec::key_establishment::encapsulation_algorithm(*node).is_some())
            .unwrap();
        assert!(
            !mechanism
                .descendants()
                .any(|node| node.has_tag_name(("http://www.w3.org/2000/09/xmldsig#", "KeyName")))
        );
        #[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
        cli_decrypts_with_named_kem_recipient(size, &result.encrypted_data_xml);
        let value = document
            .descendants()
            .find(|node| node.has_tag_name(("http://www.w3.org/2001/04/xmlenc#", "CipherValue")))
            .unwrap();
        let original = value.text().unwrap();
        let replacement = format!(
            "{}{}",
            if original.starts_with('A') { "B" } else { "A" },
            &original[1..]
        );
        let tampered = result
            .encrypted_data_xml
            .replacen(original, &replacement, 1);
        let policy = xml_sec::policy::DecryptionPolicy {
            key_establishment: xml_sec::policy::KeyEstablishmentPolicy {
                encapsulation_algorithms: [private.algorithm()].into(),
                ..xml_sec::policy::KeyEstablishmentPolicy::default()
            },
            ..xml_sec::policy::DecryptionPolicy::default()
        };
        // Valid-width KEM rejection remains implicit, but GCM must not release
        // plaintext under the resulting rejection secret.
        assert!(
            xml_sec::xmlenc::DecryptContext::new(&resolver)
                .policy(policy)
                .decrypt(&tampered)
                .is_err()
        );
    }
}

/// Decrypt a password-protected PKCS#8 fixture, rejecting a wrong password.
/// PEM and DER containers were encrypted independently with different
/// salts/IVs, so callers compare recovered key identities, not ciphertext bytes.
fn protected_fixture_key(encrypted: &[u8]) -> RustCryptoMlKemPrivateKey {
    let info = pkcs8::EncryptedPrivateKeyInfoRef::from_der(encrypted).expect("encrypted DER");
    assert!(info.decrypt("incorrect password").is_err());
    let decrypted = info.decrypt("secret123").expect("fixture password");
    RustCryptoMlKemPrivateKey::from_pkcs8_der(decrypted.as_bytes()).expect("decrypted DER")
}

#[test]
fn all_donor_key_formats_preserve_the_exact_key_pair() {
    // Independent OpenSSL-generated fixtures prevent mutually incorrect local
    // import/export implementations from hiding behind a local round-trip.
    for (algorithm, name) in [
        (KeyEncapsulationAlgorithm::MlKem512, "ml-kem-512"),
        (KeyEncapsulationAlgorithm::MlKem768, "ml-kem-768"),
        (KeyEncapsulationAlgorithm::MlKem1024, "ml-kem-1024"),
    ] {
        let public = fixture(&format!("{name}-pubkey.der"));
        let public_key = RustCryptoMlKemPublicKey::from_spki_der(&public).expect("public DER");
        assert_eq!(
            public_key.to_spki_der().expect("SPKI export").as_bytes(),
            public
        );
        let public_pem = pem::parse(fixture(&format!("{name}-pubkey.pem"))).expect("public PEM");
        assert_eq!(public_pem.contents(), public);

        let private = zeroize::Zeroizing::new(fixture(&format!("{name}-key.der")));
        let private_pem = pem::parse(fixture(&format!("{name}-key.pem"))).expect("private PEM");
        assert_eq!(private_pem.contents(), private.as_slice());
        let key = RustCryptoMlKemPrivateKey::from_pkcs8_der(&private).expect("private DER");
        let provider_public = RustCryptoProvider
            .import_encapsulation_key(algorithm, &public)
            .expect("provider public import");
        let provider_private = RustCryptoProvider
            .import_decapsulation_key(algorithm, &private)
            .expect("provider private import");
        let protected = protected_fixture_key(&fixture(&format!("{name}-key.p8-der")));
        let protected_pem = protected_fixture_key(
            pem::parse(fixture(&format!("{name}-key.p8-pem")))
                .expect("encrypted PEM")
                .contents(),
        );
        assert_eq!(key.algorithm(), algorithm);
        assert_eq!(protected.algorithm(), algorithm);
        assert_eq!(
            key.public_key()
                .to_spki_der()
                .expect("public export")
                .as_bytes(),
            public
        );
        assert_eq!(protected.public_key().to_bytes(), public_key.to_bytes());
        assert_eq!(protected_pem.public_key().to_bytes(), public_key.to_bytes());

        let encapsulated = RustCryptoProvider
            .encapsulate_key(&public_key)
            .expect("encapsulation");
        assert_eq!(
            *RustCryptoProvider
                .decapsulate_key(provider_private.as_ref(), &encapsulated.ciphertext)
                .expect("opaque decapsulation"),
            *encapsulated.shared_secret
        );
        let opaque_encapsulation = RustCryptoProvider
            .encapsulate_key(provider_public.as_ref())
            .expect("opaque encapsulation");
        assert_eq!(
            *RustCryptoProvider
                .decapsulate_key(&key, &opaque_encapsulation.ciphertext)
                .expect("opaque key identity"),
            *opaque_encapsulation.shared_secret
        );
        let different_set = if algorithm == KeyEncapsulationAlgorithm::MlKem512 {
            KeyEncapsulationAlgorithm::MlKem768
        } else {
            KeyEncapsulationAlgorithm::MlKem512
        };
        assert!(
            RustCryptoProvider
                .import_encapsulation_key(different_set, &public)
                .is_err()
        );
        assert!(
            RustCryptoProvider
                .import_decapsulation_key(different_set, &private)
                .is_err()
        );
        for private_key in [&key, &protected, &protected_pem] {
            assert_eq!(
                *RustCryptoProvider
                    .decapsulate_key(private_key, &encapsulated.ciphertext)
                    .expect("decapsulation"),
                *encapsulated.shared_secret
            );
            let expanded = private_key
                .to_pkcs8_der(MlKemPrivateKeyEncoding::Expanded)
                .expect("expanded export");
            let reimported = RustCryptoMlKemPrivateKey::from_pkcs8_der(expanded.as_bytes())
                .expect("expanded reimport");
            assert_eq!(
                *RustCryptoProvider
                    .decapsulate_key(&reimported, &encapsulated.ciphertext)
                    .expect("expanded decapsulation"),
                *encapsulated.shared_secret
            );
        }
    }
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_refuses_xml_data_template_with_referenced_recipient_metadata() {
    // With --xml-data only the filled EncryptedData moves into the data document, as
    // libxmlsec1's xmlSecReplaceNode does. Mechanism metadata referenced from elsewhere
    // in the template would dangle, so the CLI refuses instead of writing output that
    // no implementation can decrypt.
    use std::fmt::Write as _;
    let directory = tempfile::tempdir().unwrap();
    let algorithm = KeyEncapsulationAlgorithm::MlKem512;
    let wanted = RustCryptoMlKemPrivateKey::from_seed(algorithm, &[7; 64]).unwrap();
    let wrong = RustCryptoMlKemPrivateKey::from_seed(algorithm, &[8; 64]).unwrap();
    let store = directory.path().join("keys.xml");
    let mut store_xml = String::from("<Keys xmlns=\"http://www.aleksey.com/xmlsec/2002\">");
    for (name, key) in [("wrong", &wrong), ("wanted", &wanted)] {
        write!(
            store_xml,
            "<d:KeyInfo xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\"><d:KeyName>{name}</d:KeyName><i:DEREncodedKeyValue xmlns:i=\"http://www.w3.org/2009/xmldsig11#\">{}</i:DEREncodedKeyValue></d:KeyInfo>",
            structured_base64::STANDARD
                .encode(key.public_key().to_spki_der().unwrap().as_bytes())
                .expect("test encoding"),
        )
        .expect("writing to a String cannot fail");
    }
    store_xml.push_str("</Keys>");
    std::fs::write(&store, store_xml).unwrap();
    let template = directory.path().join("template.xml");
    let plaintext = directory.path().join("plaintext.xml");
    let encrypted = directory.path().join("encrypted.xml");
    std::fs::write(&plaintext, "<message>referenced recipient</message>").unwrap();
    std::fs::write(&template, format!(
        "<root xmlns:x=\"http://www.w3.org/2001/04/xmlenc#\" xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\" xmlns:i=\"http://www.w3.org/2009/xmldsig11#\"><x:EncryptedData Id=\"data\"><x:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/><d:KeyInfo><i:KeyInfoReference URI=\"#mechanism\"/></d:KeyInfo><x:CipherData><x:CipherValue/></x:CipherData></x:EncryptedData><d:KeyInfo Id=\"mechanism\"><x:EncryptedKey><x:EncryptionMethod Algorithm=\"{}\"/><d:KeyInfo><i:KeyInfoReference URI=\"#recipient\"/></d:KeyInfo><x:CipherData><x:CipherValue/></x:CipherData></x:EncryptedKey></d:KeyInfo><d:KeyInfo custom=\"recipient\"><d:KeyName>wanted</d:KeyName></d:KeyInfo></root>",
        algorithm.uri(),
    )).unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["encrypt", "--add-id-attr", "custom", "--keys-file"])
        .arg(&store)
        .arg("--xml-data")
        .arg(&plaintext)
        .arg("--output")
        .arg(&encrypted)
        .arg(&template)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("references #mechanism outside itself"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!encrypted.exists(), "a refused encryption writes no output");
}

/// The CLI must refuse this encryption template before creating output;
/// an ordinary AES KEK cannot execute its preserved nested mechanism.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn cli_rejects_unexecutable_nested_template(
    directory: &std::path::Path,
    input: &std::path::Path,
    content_key: &[u8],
) {
    let aes = directory.join("aes.bin");
    let data = directory.join("data.bin");
    let encrypted = directory.join("invalid-output.xml");
    std::fs::write(&aes, content_key).unwrap();
    std::fs::write(&data, b"new plaintext").unwrap();
    let rejected = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["encrypt", "--aes-key"])
        .arg(&aes)
        .arg("--binary-data")
        .arg(&data)
        .arg("--output")
        .arg(&encrypted)
        .arg(input)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("nested ML-KEM EncryptedKey"));
    assert!(!encrypted.exists());
}

/// Unrelated KEM recipients must be excluded before CLI ambiguity checks;
/// both URI associations and carried content-key names are authoritative.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn cli_skips_unrelated_nested_recipients(
    xml: &str,
    input: &std::path::Path,
    key: &std::path::Path,
) {
    // The key-wrap EncryptedKey encloses the ML-KEM EncryptedKey, so it opens
    // first and closes last; its own metadata goes before its own end tag.
    let key_start = xml.find("<x:EncryptedKey>").unwrap();
    let key_end = xml.rfind("</x:EncryptedKey>").unwrap() + "</x:EncryptedKey>".len();
    let key_xml = &xml[key_start..key_end];
    let with_metadata = |metadata: &str| {
        let close = key_xml.rfind("</x:EncryptedKey>").unwrap();
        format!("{}{metadata}{}", &key_xml[..close], &key_xml[close..])
    };
    for (matching, unrelated, content_name, id_attribute) in [
        (
            "<x:ReferenceList><x:DataReference URI=\"#target\"/></x:ReferenceList>",
            "<x:ReferenceList><x:DataReference URI=\"#other\"/></x:ReferenceList>",
            "",
            "Id",
        ),
        (
            "<x:CarriedKeyName>session</x:CarriedKeyName>",
            "<x:CarriedKeyName>other</x:CarriedKeyName>",
            "<d:KeyName>session</d:KeyName>",
            "Id",
        ),
        (
            "<x:ReferenceList><x:DataReference URI=\"#target\"/></x:ReferenceList>",
            "<x:ReferenceList><x:DataReference URI=\"#other\"/></x:ReferenceList>",
            "",
            "custom",
        ),
    ] {
        let selected = with_metadata(matching);
        let skipped = with_metadata(unrelated);
        let associated = xml
            .replace(key_xml, &format!("{skipped}{selected}"))
            .replacen(
                "<x:EncryptedData ",
                &format!("<x:EncryptedData {id_attribute}=\"target\" "),
                1,
            )
            .replacen("<d:KeyInfo>", &format!("<d:KeyInfo>{content_name}"), 1);
        std::fs::write(input, associated).unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
            .args(["decrypt", "--add-id-attr", "custom", "--pkcs8-der"])
            .arg(key)
            .arg(input)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"nested KEM plaintext");
    }
}

/// Nothing unwraps a key of an unknown method, so the KEM recipient nested in
/// it is no second recipient beside the usable one.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn cli_skips_a_recipient_below_an_unsupported_method(
    xml: &str,
    input: &std::path::Path,
    key: &std::path::Path,
) {
    let key_start = xml.find("<x:EncryptedKey>").unwrap();
    let unusable = xml[key_start..xml.rfind("</x:EncryptedKey>").unwrap()].replacen(
        "http://www.w3.org/2001/04/xmlenc#kw-aes256",
        "urn:unsupported:wrap",
        1,
    );
    std::fs::write(
        input,
        format!(
            "{}{unusable}</x:EncryptedKey>{}",
            &xml[..key_start],
            &xml[key_start..]
        ),
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["decrypt", "--pkcs8-der"])
        .arg(key)
        .arg(input)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"nested KEM plaintext");
}

/// A lone KEM recipient whose list names other data is selected, as
/// libxmlsec1 skips the list. Where the data names its content key, an
/// explicit key of that name decrypts without that recipient; without a name
/// a symmetric key is refused for what the recipient needs.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn cli_uses_an_unlisted_nested_recipient(
    xml: &str,
    directory: &std::path::Path,
    key: &std::path::Path,
    content_key: &[u8],
) {
    let close = xml.rfind("</x:EncryptedKey>").unwrap();
    let list = "<x:ReferenceList><x:DataReference URI=\"#other\"/></x:ReferenceList>";
    let unnamed = format!("{}{list}{}", &xml[..close], &xml[close..]);
    let named = format!(
        "{}{list}<x:CarriedKeyName>session</x:CarriedKeyName>{}",
        &xml[..close],
        &xml[close..]
    )
    .replacen(
        "<d:KeyInfo>",
        "<d:KeyInfo><d:KeyName>session</d:KeyName>",
        1,
    );
    let content = directory.join("content.bin");
    std::fs::write(&content, content_key).unwrap();
    let wrong = directory.join("wrong.bin");
    std::fs::write(&wrong, vec![0; content_key.len()]).unwrap();
    let input = directory.join("unlisted.xml");
    for (document, option, key, refusal) in [
        (&unnamed, "--pkcs8-der", key, None),
        (&named, "--pkcs8-der", key, None),
        (&named, "--aes-key:session", content.as_path(), None),
        (
            &named,
            "--aes-key:session",
            wrong.as_path(),
            Some("XML encryption operation failed"),
        ),
        (
            &unnamed,
            "--aes-key",
            content.as_path(),
            Some("requires a recipient private key, not --aes-key"),
        ),
    ] {
        std::fs::write(&input, document).unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
            .args(["decrypt", option])
            .arg(key)
            .arg(&input)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if let Some(refusal) = refusal {
            assert!(!output.status.success(), "{option}");
            assert!(stderr.contains(refusal), "{option}: {stderr}");
        } else {
            assert!(output.status.success(), "{option}: {stderr}");
            assert_eq!(output.stdout, b"nested KEM plaintext");
        }
    }
}

/// The executable must select the recipient inside `EncryptedKey` as well,
/// rather than assuming every private recipient is RSA.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn cli_selects_nested_kem_recipient(
    xml: &str,
    private: &RustCryptoMlKemPrivateKey,
    content_key: &[u8],
) {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("nested.xml");
    let key = directory.path().join("recipient.der");
    std::fs::write(&input, xml).unwrap();
    cli_rejects_unexecutable_nested_template(directory.path(), &input, content_key);
    std::fs::write(
        &key,
        private
            .to_pkcs8_der(MlKemPrivateKeyEncoding::Seed)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"))
        .args(["decrypt", "--pkcs8-der"])
        .arg(&key)
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"nested KEM plaintext");
    cli_skips_unrelated_nested_recipients(xml, &input, &key);
    cli_skips_a_recipient_below_an_unsupported_method(xml, &input, &key);
    cli_uses_an_unlisted_nested_recipient(xml, directory.path(), &key, content_key);
}

#[cfg(feature = "xmlenc")]
#[test]
fn nested_kem_wrap_recovery_shares_the_operation_budget() {
    // A KEM supplies an AES-KW KEK, not the content key. Nested execution
    // must preserve the same permission and zero-attempt rejection boundary.
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .unwrap();
    let result = RustCryptoProvider
        .encapsulate_key(&private.public_key())
        .unwrap();
    let content_key = [9; 32];
    let wrapped = RustCryptoProvider
        .wrap_key(
            xml_sec::xmlenc::KeyWrapAlgorithm::AesKw256,
            result.shared_secret.as_slice(),
            &content_key,
        )
        .unwrap();
    let ciphertext = RustCryptoProvider
        .encrypt_data(
            xml_sec::xmlenc::DataEncryptionAlgorithm::Aes256Gcm,
            &content_key,
            b"nested KEM plaintext",
        )
        .unwrap();
    let encode = |bytes: &[u8]| {
        structured_base64::STANDARD
            .encode(bytes)
            .expect("test encoding")
    };
    let xml = format!(
        "<x:EncryptedData xmlns:x=\"http://www.w3.org/2001/04/xmlenc#\" xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\"><x:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\"/><d:KeyInfo><x:EncryptedKey><x:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes256\"/><d:KeyInfo><x:EncryptedKey><x:EncryptionMethod Algorithm=\"{}\"/><x:CipherData><x:CipherValue>{}</x:CipherValue></x:CipherData></x:EncryptedKey></d:KeyInfo><x:CipherData><x:CipherValue>{}</x:CipherValue></x:CipherData></x:EncryptedKey></d:KeyInfo><x:CipherData><x:CipherValue>{}</x:CipherValue></x:CipherData></x:EncryptedData>",
        private.algorithm().uri(),
        encode(&result.ciphertext),
        encode(&wrapped),
        encode(&ciphertext)
    );
    let resolver = xml_sec::xmlenc::EncapsulationDecryptor::new(&private);
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(private.algorithm());
    assert_eq!(
        xml_sec::xmlenc::DecryptContext::new(&resolver)
            .policy(policy.clone())
            .decrypt(&xml)
            .unwrap()
            .output,
        xml_sec::xmlenc::DecryptedContent::Bytes(b"nested KEM plaintext".to_vec())
    );
    policy.key_establishment.max_encapsulation_operations = 0;
    assert!(
        xml_sec::xmlenc::DecryptContext::new(&resolver)
            .policy(policy)
            .decrypt(&xml)
            .is_err()
    );
    #[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
    cli_selects_nested_kem_recipient(&xml, &private, &content_key);
    // Nested KeyReference associations must select only the KEM protecting the
    // parent key, including a caller-registered ID rather than a typed Id field.
    let mechanism_start = xml
        .find(&format!(
            "<x:EncryptedKey><x:EncryptionMethod Algorithm=\"{}\"",
            private.algorithm().uri()
        ))
        .unwrap();
    // The inner ML-KEM EncryptedKey closes first.
    let mechanism_end = xml.find("</x:EncryptedKey>").unwrap() + "</x:EncryptedKey>".len();
    let mechanism = &xml[mechanism_start..mechanism_end];
    let nested = |target: &str| {
        format!(
            "<x:EncryptedKey><x:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes256\"/><d:KeyInfo>{mechanism}</d:KeyInfo><x:CipherData><x:CipherValue>{}</x:CipherValue></x:CipherData><x:ReferenceList><x:KeyReference URI=\"#{target}\"/></x:ReferenceList></x:EncryptedKey>",
            encode(&wrapped)
        )
    };
    let associated = xml
        .replace(
            mechanism,
            &format!("{}{}", nested("other"), nested("parent")),
        )
        .replacen("<x:EncryptedKey>", "<x:EncryptedKey custom=\"parent\">", 1);
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(private.algorithm());
    let document = xml_sec::XmlDomDocument::parse(&associated).unwrap();
    let inspection = xml_sec::xmlenc::inspect_encrypted_data_node_with_context(
        document.root_element(),
        &policy,
        xml_sec::XmlBackend::default(),
        &RustCryptoProvider,
        &[xml_sec::IdAttributeRegistration::global("custom")],
    )
    .unwrap();
    assert_eq!(
        inspection.recipient_encapsulation().unwrap().algorithm,
        private.algorithm()
    );
    assert!(inspection.requires_document_context());
}

/// `EncryptedKey` recipients of one content key, for documents that mix the
/// kinds of key a recipient may hold.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
struct MixedRecipients {
    content_key: [u8; 32],
    wrapping_key: [u8; 32],
    ciphertext: String,
    /// Transported to the RSA fixture key.
    rsa: String,
    /// Wrapped with `wrapping_key`.
    wrapped: String,
    /// Wrapped with a key encapsulated for the ML-KEM key.
    encapsulated: String,
    /// The encapsulation alone; its secret is the key of `direct_ciphertext`.
    direct: String,
    direct_ciphertext: String,
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
impl MixedRecipients {
    fn new(recipient: &RustCryptoMlKemPrivateKey) -> Self {
        use xml_sec::xmlenc::{DataEncryptionAlgorithm, KeyWrapAlgorithm, RsaOaepParameters};
        let (content_key, wrapping_key) = ([9; 32], [5; 32]);
        let encode = |bytes: &[u8]| {
            structured_base64::STANDARD
                .encode(bytes)
                .expect("test encoding")
        };
        let wrap = |kek: &[u8]| {
            RustCryptoProvider
                .wrap_key(KeyWrapAlgorithm::AesKw256, kek, &content_key)
                .expect("AES key wrap")
        };
        let key = |method: &str, info: &str, value: &[u8]| {
            format!(
                "<x:EncryptedKey><x:EncryptionMethod Algorithm=\"{method}\"/>{info}<x:CipherData><x:CipherValue>{}</x:CipherValue></x:CipherData>",
                encode(value)
            )
        };
        let public = pem::parse(
            std::fs::read(fixture_path("keys/rsa/rsa-2048-pubkey.pem")).expect("RSA public key"),
        )
        .expect("PEM public key");
        let transport = xml_sec::provider::RustCryptoRsaPublicKey::from_spki_der(public.contents())
            .expect("RSA SPKI");
        let transported = RustCryptoProvider
            .transport_key(&transport, &RsaOaepParameters::legacy(), &content_key)
            .expect("RSA-OAEP transport");
        let secret = RustCryptoProvider
            .encapsulate_key(&recipient.public_key())
            .expect("ML-KEM encapsulation");
        let direct = key(recipient.algorithm().uri(), "", &secret.ciphertext);
        let mechanism = format!("<d:KeyInfo>{direct}</x:EncryptedKey></d:KeyInfo>");
        let kw = KeyWrapAlgorithm::AesKw256.uri();
        let encrypt = |key: &[u8]| {
            encode(
                &RustCryptoProvider
                    .encrypt_data(DataEncryptionAlgorithm::Aes256Gcm, key, b"mixed recipients")
                    .expect("content encryption"),
            )
        };
        Self {
            content_key,
            wrapping_key,
            ciphertext: encrypt(&content_key),
            direct_ciphertext: encrypt(secret.shared_secret.as_slice()),
            direct,
            rsa: key(
                "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
                "",
                &transported,
            ),
            wrapped: key(kw, "", &wrap(&wrapping_key)),
            encapsulated: key(kw, &mechanism, &wrap(secret.shared_secret.as_slice())),
        }
    }

    /// The recipient with the `KeyName` of the key that serves `method`, its
    /// own or that of the encapsulation inside it.
    fn named(recipient: &str, method: &str, name: &str) -> String {
        let method = format!("{method}\"/>");
        assert!(recipient.contains(&method), "the recipient has the method");
        let info = format!("{method}<d:KeyInfo><d:KeyName>{name}</d:KeyName></d:KeyInfo>");
        recipient.replacen(&method, &info, 1)
    }

    /// One recipient, closed after the `ReferenceList` naming `target`.
    fn listed(recipient: &str, target: Option<&str>) -> String {
        let list = target.map_or_else(String::new, |target| {
            format!("<x:ReferenceList><x:DataReference URI=\"#{target}\"/></x:ReferenceList>")
        });
        format!("{recipient}{list}</x:EncryptedKey>")
    }

    /// The document whose data has this `KeyInfo` content.
    fn document(&self, key_info: &str) -> String {
        format!(
            "<x:EncryptedData xmlns:x=\"http://www.w3.org/2001/04/xmlenc#\" xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"data\"><x:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\"/><d:KeyInfo>{key_info}</d:KeyInfo><x:CipherData><x:CipherValue>{}</x:CipherValue></x:CipherData></x:EncryptedData>",
            self.ciphertext
        )
    }
}

/// Run the command on a [`MixedRecipients`] document; what it reported unless
/// it wrote the plaintext.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn decrypt_mixed_recipients(
    keys: &[(&str, &std::ffi::OsStr)],
    input: &std::ffi::OsStr,
) -> Result<(), String> {
    let plaintext = run_decrypt(keys, input)?;
    if plaintext == b"mixed recipients" {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&plaintext).into_owned())
}

/// The ML-KEM key as a PKCS#8 file for `--pkcs8-der`.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn write_recipient_key(
    directory: &tempfile::TempDir,
    private: &RustCryptoMlKemPrivateKey,
) -> std::path::PathBuf {
    let path = directory.path().join("recipient.der");
    let der = private
        .to_pkcs8_der(MlKemPrivateKeyEncoding::Seed)
        .expect("ML-KEM PKCS#8");
    std::fs::write(&path, der.as_bytes()).expect("test file");
    path
}

/// What `decrypt` wrote, or what it reported when it failed.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn run_decrypt(
    keys: &[(&str, &std::ffi::OsStr)],
    input: &std::ffi::OsStr,
) -> Result<Vec<u8>, String> {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_xmlsec1"));
    command.arg("decrypt");
    for (option, key) in keys {
        command.arg(option).arg(key);
    }
    let output = command
        .arg(input)
        .output()
        .map_err(|error| error.to_string())?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    Err(String::from_utf8_lossy(&output.stderr).into_owned())
}

/// The key the caller supplies decides which recipient the command uses. A
/// listed recipient of another kind yields it no key, so the recipient the
/// lists exclude is tried, as the library does; and an ML-KEM recipient beside
/// the caller's own never keeps an RSA or symmetric key from being used.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_uses_the_recipient_of_the_supplied_key() {
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let directory = tempfile::tempdir().expect("test directory");
    let write = |name: &str, bytes: &[u8]| {
        let path = directory.path().join(name);
        std::fs::write(&path, bytes).expect("test file");
        path.into_os_string()
    };
    let kem_key = write(
        "recipient.der",
        private
            .to_pkcs8_der(MlKemPrivateKeyEncoding::Seed)
            .expect("ML-KEM PKCS#8")
            .as_bytes(),
    );
    let content_key = write("content.bin", &keys.content_key);
    let wrapping_key = write("wrapping.bin", &keys.wrapping_key);
    let store = write(
        "keys.xml",
        format!(
            "<Keys xmlns=\"http://www.aleksey.com/xmlsec/2002\"><d:KeyInfo xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\"><d:KeyName>session</d:KeyName><d:KeyValue><AESKeyValue>{}</AESKeyValue></d:KeyValue></d:KeyInfo></Keys>",
            structured_base64::STANDARD
                .encode(&keys.content_key)
                .expect("test encoding")
        )
        .as_bytes(),
    );
    let rsa_key = fixture_path("keys/rsa/rsa-2048-key.pem").into_os_string();
    let mut rsa_with_certificate = rsa_key.clone();
    rsa_with_certificate.push(",");
    rsa_with_certificate.push(fixture_path("keys/rsa/rsa-2048-cert.pem"));

    let listed = |key: &str| MixedRecipients::listed(key, Some("data"));
    let excluded = |key: &str| MixedRecipients::listed(key, Some("other"));
    let unlisted = |key: &str| MixedRecipients::listed(key, None);
    let name = "<d:KeyName>session</d:KeyName>";
    let rsa_first = format!("{}{}", listed(&keys.rsa), excluded(&keys.encapsulated));
    let rsa_and_two = format!("{rsa_first}{}", excluded(&keys.encapsulated));
    let both = format!("{}{}", unlisted(&keys.encapsulated), unlisted(&keys.rsa));
    let wrap_first = format!("{}{}", listed(&keys.wrapped), excluded(&keys.encapsulated));
    let named = format!("{name}{}", excluded(&keys.encapsulated));
    let mut failures = Vec::new();
    for (case, key_info, option, key) in [
        (
            "listed RSA, ML-KEM key",
            &rsa_first,
            "--pkcs8-der",
            &kem_key,
        ),
        ("listed RSA, RSA key", &rsa_first, "--privkey-pem", &rsa_key),
        (
            "listed RSA, RSA key and certificate",
            &rsa_first,
            "--privkey-pem",
            &rsa_with_certificate,
        ),
        (
            "listed RSA, two excluded ML-KEM, RSA key",
            &rsa_and_two,
            "--privkey-pem",
            &rsa_key,
        ),
        ("no lists, ML-KEM key", &both, "--pkcs8-der", &kem_key),
        (
            "no lists, named ML-KEM key",
            &both,
            "--pkcs8-der:mine",
            &kem_key,
        ),
        ("no lists, RSA key", &both, "--privkey-pem", &rsa_key),
        (
            "listed wrap, ML-KEM key",
            &wrap_first,
            "--pkcs8-der",
            &kem_key,
        ),
        (
            "listed wrap, AES key",
            &wrap_first,
            "--aes-key",
            &wrapping_key,
        ),
        ("named data, ML-KEM key", &named, "--pkcs8-der", &kem_key),
        (
            "named data, AES key",
            &named,
            "--aes-key:session",
            &content_key,
        ),
        ("named data, key store", &named, "--keys-file", &store),
    ] {
        let input = write("mixed.xml", keys.document(key_info).as_bytes());
        if let Err(error) = decrypt_mixed_recipients(&[(option, key)], &input) {
            failures.push(format!("{case}: {error}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// RSA and ML-KEM private keys supplied together are each kept for the
/// recipients of their kind: an RSA recipient's name does not drop the key an
/// ML-KEM recipient asks for, and keys of two kinds may share a name.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_keeps_supplied_keys_of_both_kinds() {
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let directory = tempfile::tempdir().expect("test directory");
    let kem = write_recipient_key(&directory, &private);
    let input = directory.path().join("mixed.xml");
    let (kem, input) = (kem.as_os_str(), input.as_os_str());
    let rsa = fixture_path("keys/rsa/rsa-2048-key.pem").into_os_string();
    let other_rsa = fixture_path("keys/rsa/rsa-4096-key.pem").into_os_string();
    let (rsa, other_rsa) = (rsa.as_os_str(), other_rsa.as_os_str());

    // The name goes behind the method the key of that kind serves.
    let recipients = |rsa_name: Option<&str>, kem_name: Option<&str>| {
        let named = |key: &str, method: &str, name: Option<&str>| {
            let key = name.map_or_else(
                || key.to_owned(),
                |name| MixedRecipients::named(key, method, name),
            );
            MixedRecipients::listed(&key, None)
        };
        keys.document(&format!(
            "{}{}",
            named(&keys.rsa, "rsa-oaep-mgf1p", rsa_name),
            named(&keys.encapsulated, "ml-kem-768", kem_name)
        ))
    };
    let mut failures = Vec::new();
    for (case, document, supplied) in [
        (
            "names, unusable RSA key",
            recipients(Some("rsa"), Some("kem")),
            [("--privkey-pem:rsa", other_rsa), ("--pkcs8-der:kem", kem)],
        ),
        (
            "names, both usable",
            recipients(Some("rsa"), Some("kem")),
            [("--privkey-pem:rsa", rsa), ("--pkcs8-der:kem", kem)],
        ),
        (
            "unnamed ML-KEM recipient, unusable RSA key",
            recipients(Some("rsa"), None),
            [("--privkey-pem:rsa", other_rsa), ("--pkcs8-der:kem", kem)],
        ),
        (
            "one name for both kinds",
            recipients(Some("shared"), Some("shared")),
            [
                ("--privkey-pem:shared", other_rsa),
                ("--pkcs8-der:shared", kem),
            ],
        ),
        (
            "no names",
            recipients(None, None),
            [("--privkey-pem", other_rsa), ("--pkcs8-der", kem)],
        ),
    ] {
        std::fs::write(input, document).expect("test file");
        if let Err(error) = decrypt_mixed_recipients(&supplied, input) {
            failures.push(format!("{case}: {error}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // A key neither recipient names is still refused.
    std::fs::write(input, recipients(Some("rsa"), Some("kem"))).expect("test file");
    let refused = decrypt_mixed_recipients(&[("--pkcs8-der:other", kem)], input);
    assert!(refused.is_err(), "no recipient names the key");
}

/// Only the recipients of the selected data decide which supplied keys are
/// loaded: another object's ML-KEM recipient does not make the command read a
/// key the selected data has no use for, while a recipient the data refers to
/// elsewhere in the document still gets its key.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_loads_keys_for_the_recipients_of_the_selected_data() {
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let directory = tempfile::tempdir().expect("test directory");
    let kem = write_recipient_key(&directory, &private);
    let missing = directory.path().join("missing.der");
    let input = directory.path().join("objects.xml");
    let rsa = fixture_path("keys/rsa/rsa-2048-key.pem").into_os_string();
    let other_rsa = fixture_path("keys/rsa/rsa-4096-key.pem").into_os_string();

    let named = |key: &str, method: &str, name: &str| {
        MixedRecipients::listed(&MixedRecipients::named(key, method, name), None)
    };
    let rsa_recipient = named(&keys.rsa, "rsa-oaep-mgf1p", "rsa");
    let kem_recipient = named(&keys.encapsulated, "ml-kem-768", "kem").replacen(
        "<x:EncryptedKey>",
        "<x:EncryptedKey Id=\"shared\">",
        1,
    );
    let other = keys
        .document(&kem_recipient)
        .replacen("Id=\"data\"", "Id=\"other\"", 1);
    let reference = "<d:RetrievalMethod URI=\"#shared\" Type=\"http://www.w3.org/2001/04/xmlenc#EncryptedKey\"/>";
    let mut failures = Vec::new();
    for (case, key_info, rsa, kem) in [
        (
            "another object's ML-KEM recipient",
            rsa_recipient.clone(),
            &rsa,
            missing.as_os_str(),
        ),
        (
            "referenced ML-KEM recipient",
            format!("{rsa_recipient}{reference}"),
            &other_rsa,
            kem.as_os_str(),
        ),
    ] {
        let selected = keys.document(&key_info).replacen(
            "Id=\"data\"",
            "Id=\"data\" Type=\"http://www.w3.org/2001/04/xmlenc#Content\"",
            1,
        );
        std::fs::write(&input, format!("<objects>{selected}{other}</objects>")).expect("test file");
        let supplied = [
            ("--node-id", std::ffi::OsStr::new("data")),
            ("--privkey-pem:rsa", rsa.as_os_str()),
            ("--pkcs8-der:kem", kem),
        ];
        match run_decrypt(&supplied, input.as_os_str()) {
            Ok(output) => {
                let output = String::from_utf8(output).expect("UTF-8 document");
                assert!(
                    output.contains("<objects>mixed recipients<x:EncryptedData"),
                    "{case}: {output}"
                );
            }
            Err(error) => failures.push(format!("{case}: {error}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Every private-key recipient of the selected data is tried with the keys of
/// its kind, in the library's order: a recipient the caller holds no key for
/// does not hide another one, wherever the document keeps them.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_tries_every_recipient_of_the_selected_data() {
    let [private, absent] = [7, 8].map(|seed| {
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[seed; 64])
            .expect("ML-KEM key")
    });
    let keys = MixedRecipients::new(&private);
    // Both helpers transport the same content key.
    let absent = MixedRecipients::new(&absent).encapsulated;
    let directory = tempfile::tempdir().expect("test directory");
    let kem = write_recipient_key(&directory, &private);
    let input = directory.path().join("objects.xml");
    let rsa = fixture_path("keys/rsa/rsa-2048-key.pem").into_os_string();
    let other_rsa = fixture_path("keys/rsa/rsa-4096-key.pem").into_os_string();
    let (kem, rsa, other_rsa) = (kem.as_os_str(), rsa.as_os_str(), other_rsa.as_os_str());

    let named = |key: &str, method: &str, name: &str| {
        MixedRecipients::listed(&MixedRecipients::named(key, method, name), None)
    };
    let alice = named(&keys.encapsulated, "ml-kem-768", "alice");
    let shared_rsa = named(&keys.rsa, "rsa-oaep-mgf1p", "rsa").replacen(
        "<x:EncryptedKey>",
        "<x:EncryptedKey Id=\"shared\">",
        1,
    );
    let other = keys
        .document(&shared_rsa)
        .replacen("Id=\"data\"", "Id=\"other\"", 1);
    let reference = "<d:RetrievalMethod URI=\"#shared\" Type=\"http://www.w3.org/2001/04/xmlenc#EncryptedKey\"/>";
    let listed = |key: &str, name: &str, target: &str| {
        let key = MixedRecipients::named(key, "ml-kem-768", name);
        MixedRecipients::listed(&key, Some(target))
    };
    let listed_first = format!(
        "{}{}",
        listed(&absent, "absent", "data"),
        listed(&keys.encapsulated, "alice", "other")
    );
    let unnamed_kem = format!(
        "{}{}",
        named(&keys.rsa, "rsa-oaep-mgf1p", "rsa"),
        MixedRecipients::listed(&keys.encapsulated, None)
    );
    let direct = named(&keys.direct, "ml-kem-768", "alice");
    let decrypted = "<objects>mixed recipients<";
    let mut failures = Vec::new();
    for (case, key_info, other, supplied, expected) in [
        (
            "another object's RSA recipient, RSA key first",
            direct.clone(),
            other.as_str(),
            vec![("--privkey-pem", other_rsa), ("--pkcs8-der:alice", kem)],
            decrypted,
        ),
        (
            "another object's RSA recipient, ML-KEM key first",
            direct.clone(),
            other.as_str(),
            vec![("--pkcs8-der:alice", kem), ("--privkey-pem", other_rsa)],
            decrypted,
        ),
        (
            "referenced RSA recipient",
            format!("{alice}{reference}"),
            other.as_str(),
            vec![("--privkey-pem:rsa", rsa)],
            decrypted,
        ),
        (
            "listed ML-KEM recipient without its key",
            listed_first,
            "",
            vec![("--pkcs8-der:alice", kem)],
            decrypted,
        ),
        (
            "two RSA keys of one name",
            unnamed_kem,
            other.as_str(),
            vec![("--privkey-pem:rsa", rsa), ("--privkey-pem:rsa", other_rsa)],
            "multiple RSA private key inputs match the same template recipient identity",
        ),
    ] {
        let mut selected = keys.document(&key_info);
        if key_info == direct {
            selected = selected.replacen(&keys.ciphertext, &keys.direct_ciphertext, 1);
        }
        let output = decrypt_beside(&input, &selected, other, supplied);
        if !output.contains(expected) {
            failures.push(format!("{case}: {output:.200}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A symmetric key opens a recipient the data only refers to, although ML-KEM
/// recipients stand in the data itself; a wrapped key whose own wrapping key
/// comes from a referenced encapsulation still asks for the private key.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_uses_a_symmetric_key_for_a_referenced_recipient() {
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let directory = tempfile::tempdir().expect("test directory");
    let input = directory.path().join("objects.xml");
    let wrapping_key = directory.path().join("wrapping.bin");
    std::fs::write(&wrapping_key, keys.wrapping_key).expect("test file");

    let namespaces = "xmlns:x=\"http://www.w3.org/2001/04/xmlenc#\" xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\"";
    let key_info =
        |content: &str| format!("<d:KeyInfo {namespaces} Id=\"shared\">{content}</d:KeyInfo>");
    let reference =
        "<i:KeyInfoReference xmlns:i=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#shared\"/>";
    let retrieval = "<d:RetrievalMethod URI=\"#shared\" Type=\"http://www.w3.org/2001/04/xmlenc#EncryptedKey\"/>";
    let wrapped = MixedRecipients::listed(&keys.wrapped, Some("data"));
    let kem = MixedRecipients::listed(&keys.encapsulated, Some("other"));
    let mechanism = format!("{}</x:EncryptedKey>", keys.direct);
    assert!(keys.encapsulated.contains(&mechanism), "the wrap holds it");
    let wrapped_by_reference = MixedRecipients::listed(
        &keys.encapsulated.replacen(&mechanism, reference, 1),
        Some("data"),
    );
    let decrypted = "<objects>mixed recipients<";
    let private_key_needed = "requires a recipient private key, not --aes-key";
    let mut failures = Vec::new();
    for (case, selected, other, expected) in [
        (
            "KeyInfoReference",
            format!("{reference}{kem}"),
            key_info(&wrapped),
            decrypted,
        ),
        (
            "RetrievalMethod",
            format!("{retrieval}{kem}"),
            wrapped.replacen(
                "<x:EncryptedKey>",
                &format!("<x:EncryptedKey {namespaces} Id=\"shared\">"),
                1,
            ),
            decrypted,
        ),
        (
            "two ML-KEM recipients",
            format!("{reference}{kem}{kem}"),
            key_info(&wrapped),
            decrypted,
        ),
        (
            "only a referenced ML-KEM recipient",
            reference.to_owned(),
            key_info(&kem),
            private_key_needed,
        ),
        (
            "a wrapped key under a referenced encapsulation",
            wrapped_by_reference,
            key_info(&mechanism),
            private_key_needed,
        ),
    ] {
        let output = decrypt_beside(
            &input,
            &keys.document(&selected),
            &other,
            [("--aes-key", wrapping_key.as_os_str())],
        );
        if !output.contains(expected) {
            failures.push(format!("{case}: {output:.200}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Refers to the key of [`shared_key`].
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
const SHARED_KEY_REFERENCE: &str =
    "<i:KeyInfoReference xmlns:i=\"http://www.w3.org/2009/xmldsig11#\" URI=\"#shared\"/>";

#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
const KEY_NAMESPACES: &str =
    "xmlns:x=\"http://www.w3.org/2001/04/xmlenc#\" xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\"";

/// A `KeyInfo` beside the data, with the wrapped `key` for it.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn shared_key(key: &str) -> String {
    let key = MixedRecipients::listed(key, Some("data"));
    format!("<d:KeyInfo {KEY_NAMESPACES} Id=\"shared\">{key}</d:KeyInfo>")
}

/// The wrapped `key` beside the data, bound to it only by its `ReferenceList`.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn detached_key(key: &str) -> String {
    MixedRecipients::listed(key, Some("data")).replacen(
        "<x:EncryptedKey>",
        &format!("<x:EncryptedKey {KEY_NAMESPACES}>"),
        1,
    )
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn encode_base64(bytes: &[u8]) -> String {
    structured_base64::STANDARD
        .encode(bytes)
        .expect("test encoding")
}

/// A symmetric key is never offered as the content key of data that asks for a
/// wrapping key, wherever the wrapped key stands and whether or not an ML-KEM
/// recipient stands beside it. CBC content shows it: without authentication
/// two candidate keys are ambiguous.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_offers_a_wrapping_key_only_for_wrapped_keys() {
    use xml_sec::xmlenc::DataEncryptionAlgorithm;
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let directory = tempfile::tempdir().expect("test directory");
    let input = directory.path().join("objects.xml");
    let wrapping_key = directory.path().join("wrapping.bin");
    std::fs::write(&wrapping_key, keys.wrapping_key).expect("test file");
    let content = RustCryptoProvider
        .encrypt_data(
            DataEncryptionAlgorithm::Aes256Cbc,
            &keys.content_key,
            b"mixed recipients",
        )
        .expect("content encryption");
    let content = encode_base64(&content);
    let (gcm, cbc) = (
        DataEncryptionAlgorithm::Aes256Gcm.uri(),
        DataEncryptionAlgorithm::Aes256Cbc.uri(),
    );

    let kem = MixedRecipients::listed(&keys.direct, None);
    let (shared, detached) = (shared_key(&keys.wrapped), detached_key(&keys.wrapped));
    let mut failures = Vec::new();
    for (case, key_info, other) in [
        (
            "referenced beside ML-KEM",
            format!("{SHARED_KEY_REFERENCE}{kem}"),
            &shared,
        ),
        ("referenced", SHARED_KEY_REFERENCE.to_owned(), &shared),
        ("detached beside ML-KEM", kem, &detached),
        ("detached", String::new(), &detached),
    ] {
        let selected = keys
            .document(&key_info)
            .replacen(&keys.ciphertext, &content, 1)
            .replacen(gcm, cbc, 1);
        let supplied = [("--aes-key", wrapping_key.as_os_str())];
        let output = decrypt_beside(&input, &selected, other, supplied);
        if !output.contains("<objects>mixed recipients<") {
            failures.push(format!("{case}: {output:.200}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Of several symmetric keys the command takes the one named by a wrapped key
/// that decryption reaches: one the data refers to, one bound to the data by
/// its `ReferenceList`, or one that wraps another wrapping key.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_selects_a_symmetric_key_by_the_name_of_any_wrapped_key() {
    use xml_sec::xmlenc::KeyWrapAlgorithm;
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let directory = tempfile::tempdir().expect("test directory");
    let input = directory.path().join("objects.xml");
    let write = |name: &str, bytes: &[u8]| {
        let path = directory.path().join(name);
        std::fs::write(&path, bytes).expect("test file");
        path.into_os_string()
    };
    let (root, unrelated) = ([6; 32], [1; 32]);
    let wrapping_key = write("wrapping.bin", &keys.wrapping_key);
    let root_key = write("root.bin", &root);
    let other_key = write("other.bin", &unrelated);
    let entry = |name: &str, key: &[u8]| {
        format!(
            "<d:KeyInfo xmlns:d=\"http://www.w3.org/2000/09/xmldsig#\"><d:KeyName>{name}</d:KeyName><d:KeyValue><AESKeyValue>{}</AESKeyValue></d:KeyValue></d:KeyInfo>",
            encode_base64(key)
        )
    };
    let store = write(
        "keys.xml",
        format!(
            "<Keys xmlns=\"http://www.aleksey.com/xmlsec/2002\">{}{}</Keys>",
            entry("other", &unrelated),
            entry("mine", &keys.wrapping_key)
        )
        .as_bytes(),
    );

    let kem = MixedRecipients::listed(&keys.direct, None);
    let named = MixedRecipients::named(&keys.wrapped, "kw-aes256", "mine");
    let (shared, detached) = (shared_key(&named), detached_key(&named));
    // The wrapping key is itself wrapped, with the key named "root".
    let method = format!("{}\"/>", KeyWrapAlgorithm::AesKw256.uri());
    let inner = RustCryptoProvider
        .wrap_key(KeyWrapAlgorithm::AesKw256, &root, &keys.wrapping_key)
        .expect("AES key wrap");
    let nested = keys.wrapped.replacen(
        &method,
        &format!(
            "{method}<d:KeyInfo><x:EncryptedKey><x:EncryptionMethod Algorithm=\"{method}<d:KeyInfo><d:KeyName>root</d:KeyName></d:KeyInfo><x:CipherData><x:CipherValue>{}</x:CipherValue></x:CipherData></x:EncryptedKey></d:KeyInfo>",
            encode_base64(&inner)
        ),
        1,
    );
    let nested = MixedRecipients::listed(&nested, None);
    let beside_kem = format!("{SHARED_KEY_REFERENCE}{kem}");
    let mine = vec![
        ("--aes-key:other", &other_key),
        ("--aes-key:mine", &wrapping_key),
    ];
    let rooted = vec![
        ("--aes-key:other", &other_key),
        ("--aes-key:root", &root_key),
    ];
    let stored = vec![("--keys-file", &store)];
    let alone = SHARED_KEY_REFERENCE;
    let mut failures = Vec::new();
    for (case, key_info, other, supplied) in [
        ("options beside ML-KEM", &*beside_kem, &*shared, &mine),
        ("store beside ML-KEM", &beside_kem, &shared, &stored),
        ("options", alone, &shared, &mine),
        ("store", alone, &shared, &stored),
        ("detached beside ML-KEM", &kem, &detached, &mine),
        ("detached", "", &detached, &mine),
        ("nested", &nested, "", &rooted),
    ] {
        let selected = keys.document(key_info);
        let supplied = supplied
            .iter()
            .map(|(option, key)| (*option, key.as_os_str()));
        let output = decrypt_beside(&input, &selected, other, supplied);
        if !output.contains("<objects>mixed recipients<") {
            failures.push(format!("{case}: {output:.200}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The document with the content of `selected`, which stands beside `other`,
/// decrypted in place, or what the command reported.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn decrypt_beside<'a>(
    input: &std::path::Path,
    selected: &str,
    other: &str,
    supplied: impl IntoIterator<Item = (&'a str, &'a std::ffi::OsStr)>,
) -> String {
    let selected = selected.replacen(
        "Id=\"data\"",
        "Id=\"data\" Type=\"http://www.w3.org/2001/04/xmlenc#Content\"",
        1,
    );
    std::fs::write(input, format!("<objects>{selected}{other}</objects>")).expect("test file");
    let mut options = vec![("--node-id", std::ffi::OsStr::new("data"))];
    options.extend(supplied);
    run_decrypt(&options, input.as_os_str()).map_or_else(
        |error| error,
        |output| String::from_utf8(output).expect("UTF-8 document"),
    )
}

/// Keys of two kinds may share a name whatever recipients stand in the
/// document, two of one kind may not, and a recipient whose `CarriedKeyName`
/// is not the key the data names does not make the command read its key.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_tells_keys_apart_by_kind_once_loaded() {
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let directory = tempfile::tempdir().expect("test directory");
    let kem = write_recipient_key(&directory, &private);
    let (input, missing) = (
        directory.path().join("mixed.xml"),
        directory.path().join("missing.der"),
    );
    let rsa = fixture_path("keys/rsa/rsa-2048-key.pem").into_os_string();
    let (kem, rsa, missing) = (kem.as_os_str(), rsa.as_os_str(), missing.as_os_str());

    let rsa_named = |name| MixedRecipients::named(&keys.rsa, "rsa-oaep-mgf1p", name);
    let kem_named = |name| MixedRecipients::named(&keys.encapsulated, "ml-kem-768", name);
    let listed = |key: &str| MixedRecipients::listed(key, None);
    let other_kem =
        keys.document(&listed(&kem_named("kem")))
            .replacen("Id=\"data\"", "Id=\"other\"", 1);
    let carried = |key: String| {
        format!(
            "<d:KeyName>content</d:KeyName>{key}<x:CarriedKeyName>other</x:CarriedKeyName></x:EncryptedKey>{}",
            listed(&kem_named("kem"))
        )
    };
    let both = |name: &'static str| {
        [("--privkey-pem", rsa), ("--pkcs8-der", kem)]
            .map(|(option, key)| (format!("{option}{name}"), key))
    };
    let unused = [
        ("--pkcs8-der:unused".into(), missing),
        ("--pkcs8-der:kem".into(), kem),
    ];
    let decrypted = "<objects>mixed recipients";
    let mut failures = Vec::new();
    for (case, key_info, other, supplied, expected) in [
        (
            "nested ML-KEM recipient",
            listed(&kem_named("shared")),
            "",
            both(":shared"),
            decrypted,
        ),
        (
            "unnamed ML-KEM recipient",
            listed(&keys.encapsulated),
            "",
            both(""),
            decrypted,
        ),
        (
            "RSA recipient beside another object's ML-KEM one",
            listed(&rsa_named("shared")),
            other_kem.as_str(),
            both(":shared"),
            decrypted,
        ),
        (
            "RSA recipient alone",
            listed(&rsa_named("shared")),
            "",
            both(":shared"),
            decrypted,
        ),
        (
            "RSA key of another content key",
            carried(rsa_named("unused")),
            "",
            unused.clone(),
            decrypted,
        ),
        (
            "ML-KEM key of another content key",
            carried(kem_named("unused")),
            "",
            unused,
            decrypted,
        ),
        (
            "two ML-KEM keys of one name",
            listed(&kem_named("shared")),
            "",
            [
                ("--pkcs8-der:shared".into(), kem),
                ("--pkcs8-der:shared".into(), kem),
            ],
            "multiple ML-KEM private key inputs match the same template recipient identity",
        ),
    ] {
        let supplied = supplied.iter().map(|(option, key)| (option.as_str(), *key));
        let output = decrypt_beside(&input, &keys.document(&key_info), other, supplied);
        if !output.contains(expected) {
            failures.push(format!("{case}: {output:.200}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// With several supplied keys only their kinds tell whose each one is: neither
/// a name nor the lack of one makes the command take an RSA key for an ML-KEM
/// recipient or the other way round.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_leaves_the_choice_between_several_keys_to_their_kind() {
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let directory = tempfile::tempdir().expect("test directory");
    let kem = write_recipient_key(&directory, &private);
    let input = directory.path().join("mixed.xml");
    let rsa = fixture_path("keys/rsa/rsa-2048-key.pem").into_os_string();
    let missing = directory.path().join("missing.der");
    let (kem, rsa, missing) = (kem.as_os_str(), rsa.as_os_str(), missing.as_os_str());

    let unnamed = MixedRecipients::listed(&keys.encapsulated, None);
    let rsa_named = |name| {
        MixedRecipients::listed(
            &MixedRecipients::named(&keys.rsa, "rsa-oaep-mgf1p", name),
            None,
        )
    };
    let two_rsa = format!("{}{}", rsa_named("b"), rsa_named("a"));
    let mut failures = Vec::new();
    for (case, key_info, supplied) in [
        (
            "unnamed ML-KEM recipient, one name for both keys",
            &unnamed,
            [("--privkey-pem:shared", rsa), ("--pkcs8-der:shared", kem)],
        ),
        (
            "unnamed ML-KEM recipient, a name for each key",
            &unnamed,
            [("--privkey-pem:a", rsa), ("--pkcs8-der:b", kem)],
        ),
        (
            "unnamed ML-KEM recipient, unnamed RSA key",
            &unnamed,
            [("--privkey-pem", rsa), ("--pkcs8-der:b", kem)],
        ),
        (
            "unnamed ML-KEM recipient, unnamed ML-KEM key",
            &unnamed,
            [("--privkey-pem:a", rsa), ("--pkcs8-der", kem)],
        ),
        (
            "unnamed ML-KEM key, a named key that is not needed",
            &unnamed,
            [("--pkcs8-der:unused", missing), ("--pkcs8-der", kem)],
        ),
        (
            "two RSA recipients, an ML-KEM key under the name of one",
            &two_rsa,
            [("--pkcs8-der:b", kem), ("--privkey-pem:a", rsa)],
        ),
    ] {
        let output = decrypt_beside(&input, &keys.document(key_info), "", supplied);
        if !output.contains("<objects>mixed recipients") {
            failures.push(format!("{case}: {output:.200}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Recipients of two kinds are alternatives: a key file of one that cannot be
/// read does not stop the key of the other, and is reported when nothing else
/// decrypts. Keys the command does not read do not count as candidates.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_uses_the_key_it_has_when_another_is_unreadable() {
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let directory = tempfile::tempdir().expect("test directory");
    let kem = write_recipient_key(&directory, &private);
    let input = directory.path().join("mixed.xml");
    let missing = directory.path().join("missing.der");
    let rsa = fixture_path("keys/rsa/rsa-2048-key.pem").into_os_string();
    let (kem, rsa, missing) = (kem.as_os_str(), rsa.as_os_str(), missing.as_os_str());

    let both = format!(
        "{}{}",
        MixedRecipients::listed(
            &MixedRecipients::named(&keys.rsa, "rsa-oaep-mgf1p", "rsa"),
            None
        ),
        MixedRecipients::listed(
            &MixedRecipients::named(&keys.encapsulated, "ml-kem-768", "kem"),
            None
        ),
    );
    let unnamed = MixedRecipients::listed(&keys.encapsulated, None);
    let extra = (0..64)
        .map(|index| format!("--pkcs8-der:extra{index}"))
        .collect::<Vec<_>>();
    let mut many = vec![("--pkcs8-der", kem)];
    many.extend(extra.iter().map(|option| (option.as_str(), missing)));

    let decrypted = "<objects>mixed recipients";
    let mut failures = Vec::new();
    for (case, key_info, supplied, expected) in [
        (
            "unreadable RSA key",
            &both,
            vec![("--privkey-pem:rsa", missing), ("--pkcs8-der:kem", kem)],
            decrypted,
        ),
        (
            "unreadable ML-KEM key",
            &both,
            vec![("--privkey-pem:rsa", rsa), ("--pkcs8-der:kem", missing)],
            decrypted,
        ),
        (
            "unreadable key and one that does not decrypt",
            &both,
            vec![("--privkey-pem:rsa", missing), ("--privkey-pem:kem", rsa)],
            "missing.der",
        ),
        (
            "more unused keys than the candidate limit",
            &unnamed,
            many,
            decrypted,
        ),
    ] {
        let output = decrypt_beside(&input, &keys.document(key_info), "", supplied);
        if !output.contains(expected) {
            failures.push(format!("{case}: {output:.200}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Only the recipients decryption tries make the command read keys: one the
/// lists leave for later costs nothing when a listed one opens the data. A
/// failure past the key is reported beside the key that could not be read.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn cli_reads_a_key_when_its_recipient_is_tried() {
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let directory = tempfile::tempdir().expect("test directory");
    let kem = write_recipient_key(&directory, &private);
    let input = directory.path().join("mixed.xml");
    let missing = directory.path().join("missing.der");
    let (kem, missing) = (kem.as_os_str(), missing.as_os_str());

    let named = MixedRecipients::named(&keys.encapsulated, "ml-kem-768", "kem");
    // With the key of the listed recipient, 64 more pass the candidate limit.
    let mut failures = Vec::new();
    for (case, unlisted, option) in [
        (
            "keys under names no recipient has",
            keys.encapsulated.clone(),
            "--pkcs8-der:extra",
        ),
        (
            "keys without a name",
            keys.encapsulated.clone(),
            "--pkcs8-der",
        ),
        (
            "keys of a named ML-KEM recipient",
            MixedRecipients::named(&keys.encapsulated, "ml-kem-768", "other"),
            "--pkcs8-der:other",
        ),
        (
            "keys of a named RSA recipient",
            MixedRecipients::named(&keys.rsa, "rsa-oaep-mgf1p", "other"),
            "--privkey-pem:other",
        ),
    ] {
        let key_info = format!(
            "{}{}",
            MixedRecipients::listed(&unlisted, Some("other")),
            MixedRecipients::listed(&named, Some("data")),
        );
        let supplied = std::iter::once(("--pkcs8-der:kem", kem))
            .chain(std::iter::repeat_n((option, missing), 64));
        let output = decrypt_beside(&input, &keys.document(&key_info), "", supplied);
        if !output.contains("<objects>mixed recipients") {
            failures.push(format!("{case}: {output:.200}"));
        }
    }
    // The same holds where every recipient takes an RSA key.
    let rsa = fixture_path("keys/rsa/rsa-2048-key.pem").into_os_string();
    let rsa_listed = |name, target| {
        let recipient = MixedRecipients::named(&keys.rsa, "rsa-oaep-mgf1p", name);
        MixedRecipients::listed(&recipient, Some(target))
    };
    let key_info = format!(
        "{}{}",
        rsa_listed("other", "other"),
        rsa_listed("rsa", "data")
    );
    let supplied = std::iter::once(("--privkey-pem:rsa", rsa.as_os_str()))
        .chain(std::iter::repeat_n(("--privkey-pem:other", missing), 64));
    let output = decrypt_beside(&input, &keys.document(&key_info), "", supplied);
    if !output.contains("<objects>mixed recipients") {
        failures.push(format!("RSA recipients only: {output:.200}"));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // The plaintext is no element, so its replacement fails with the key found.
    let both = format!(
        "{}{}",
        MixedRecipients::listed(
            &MixedRecipients::named(&keys.rsa, "rsa-oaep-mgf1p", "rsa"),
            None
        ),
        MixedRecipients::listed(&named, None),
    );
    let element = keys.document(&both).replacen(
        "Id=\"data\"",
        "Id=\"data\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"",
        1,
    );
    std::fs::write(&input, format!("<objects>{element}</objects>")).expect("test file");
    let node = ("--node-id", std::ffi::OsStr::new("data"));
    let readable = [node, ("--pkcs8-der:kem", kem)];
    let failure = run_decrypt(&readable, input.as_os_str()).expect_err("not an element");
    let unreadable = [node, ("--privkey-pem:rsa", missing), readable[1]];
    let reported = run_decrypt(&unreadable, input.as_os_str()).expect_err("not an element");
    assert!(
        reported.contains(failure.trim()),
        "{failure}\n---\n{reported}"
    );
    assert!(reported.contains("missing.der"), "{reported}");
}

/// The inspection names the recipient decryption falls back to: neither a
/// listed key of another kind nor an absent `CarriedKeyName` hides it, and a
/// listed ML-KEM recipient still comes first.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
#[test]
fn inspection_finds_the_recipient_decryption_falls_back_to() {
    use xml_sec::policy::ReferenceListAssociation;
    let private =
        RustCryptoMlKemPrivateKey::from_seed(KeyEncapsulationAlgorithm::MlKem768, &[7; 64])
            .expect("ML-KEM key");
    let keys = MixedRecipients::new(&private);
    let excluded = MixedRecipients::listed(&keys.encapsulated, Some("other"));
    let listed = |key: &str| MixedRecipients::listed(key, Some("data"));
    for (key_info, association, found) in [
        (
            format!("{}{excluded}", listed(&keys.rsa)),
            ReferenceListAssociation::Preferred,
            true,
        ),
        (
            format!("<d:KeyName>session</d:KeyName>{excluded}"),
            ReferenceListAssociation::Preferred,
            true,
        ),
        (
            // One listed and one excluded recipient are not ambiguous.
            format!("{excluded}{}", listed(&keys.encapsulated)),
            ReferenceListAssociation::Preferred,
            true,
        ),
        (
            excluded
                .replacen(
                    "</x:ReferenceList>",
                    "</x:ReferenceList><x:CarriedKeyName>other</x:CarriedKeyName>",
                    1,
                )
                .replacen(
                    "<x:EncryptedKey>",
                    "<d:KeyName>session</d:KeyName><x:EncryptedKey>",
                    1,
                ),
            ReferenceListAssociation::Preferred,
            false,
        ),
        (
            format!("{}{excluded}", listed(&keys.rsa)),
            ReferenceListAssociation::Required,
            false,
        ),
    ] {
        let mut policy = xml_sec::policy::DecryptionPolicy {
            reference_list_association: association,
            ..xml_sec::policy::DecryptionPolicy::default()
        };
        policy
            .key_establishment
            .encapsulation_algorithms
            .insert(private.algorithm());
        let xml = keys.document(&key_info);
        let document = xml_sec::XmlDomDocument::parse(&xml).expect("test document");
        let inspection = xml_sec::xmlenc::inspect_encrypted_data_node_with_context(
            document.root_element(),
            &policy,
            xml_sec::XmlBackend::default(),
            &RustCryptoProvider,
            &[],
        )
        .expect("inspection");
        assert_eq!(
            inspection.recipient_encapsulation().is_some(),
            found,
            "{association:?}: {key_info}"
        );
    }
}

#[test]
fn reciprocal_openssl_encapsulation_and_private_encodings() {
    // Fixed donor vectors above always run. Like the other live-oracle tests,
    // OPENSSL_BIN requests reciprocal execution and makes any oracle error fatal.
    let Some(binary) = std::env::var_os("OPENSSL_BIN") else {
        return;
    };
    let directory = tempfile::tempdir().expect("isolated oracle workspace");
    let private_path = directory.path().join("private.der");
    let public_path = directory.path().join("public.der");
    let ciphertext_path = directory.path().join("ciphertext");
    let secret_path = directory.path().join("secret");
    let run = |arguments: &[&std::ffi::OsStr]| {
        let output = std::process::Command::new(&binary)
            .args(arguments)
            .output()
            .expect("OpenSSL oracle");
        assert!(
            output.status.success(),
            "OpenSSL failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    for algorithm in [
        KeyEncapsulationAlgorithm::MlKem512,
        KeyEncapsulationAlgorithm::MlKem768,
        KeyEncapsulationAlgorithm::MlKem1024,
    ] {
        let key = RustCryptoMlKemPrivateKey::generate(&RustCryptoProvider, algorithm)
            .expect("ML-KEM key generation");
        let public = key.public_key();
        std::fs::write(
            &public_path,
            public.to_spki_der().expect("SPKI export").as_bytes(),
        )
        .expect("oracle public key");
        run(&[
            "pkeyutl".as_ref(),
            "-encap".as_ref(),
            "-pubin".as_ref(),
            "-inkey".as_ref(),
            public_path.as_os_str(),
            "-out".as_ref(),
            ciphertext_path.as_os_str(),
            "-secret".as_ref(),
            secret_path.as_os_str(),
        ]);
        let ciphertext = std::fs::read(&ciphertext_path).expect("OpenSSL ciphertext");
        let secret = zeroize::Zeroizing::new(std::fs::read(&secret_path).expect("OpenSSL secret"));
        assert_eq!(secret.len(), 32);
        assert_eq!(
            RustCryptoProvider
                .decapsulate_key(&key, &ciphertext)
                .expect("RustCrypto decapsulation")
                .as_slice(),
            secret.as_slice()
        );
        let encapsulated = RustCryptoProvider
            .encapsulate_key(&public)
            .expect("RustCrypto encapsulation");
        std::fs::write(&ciphertext_path, &encapsulated.ciphertext).expect("oracle ciphertext");
        for encoding in [
            MlKemPrivateKeyEncoding::Seed,
            MlKemPrivateKeyEncoding::Expanded,
            MlKemPrivateKeyEncoding::Combined,
        ] {
            // Every RFC 9935 representation must identify the same real key
            // when decoded by an independent implementation, not just our reader.
            std::fs::write(
                &private_path,
                key.to_pkcs8_der(encoding)
                    .expect("private export")
                    .as_bytes(),
            )
            .expect("oracle private key");
            run(&[
                "pkeyutl".as_ref(),
                "-decap".as_ref(),
                "-inkey".as_ref(),
                private_path.as_os_str(),
                "-in".as_ref(),
                ciphertext_path.as_os_str(),
                "-secret".as_ref(),
                secret_path.as_os_str(),
            ]);
            let decoded = zeroize::Zeroizing::new(
                std::fs::read(&secret_path).expect("oracle decapsulation secret"),
            );
            assert_eq!(
                decoded.as_slice(),
                encapsulated.shared_secret.as_slice(),
                "{algorithm:?} {encoding:?}"
            );
        }
    }
}
