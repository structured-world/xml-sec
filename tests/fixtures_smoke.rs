//! Smoke tests verifying that donor test fixtures are present, readable,
//! and structurally valid. Downstream conformance tests rely on these
//! fixture corpora remaining complete.

use std::fs;
use std::path::Path;

#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
#[path = "common/xmlenc_snapshot.rs"]
mod xmlenc_snapshot;

#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
#[test]
fn complete_xmlenc_snapshot_has_exact_hash_inventory() {
    // Names alone cannot detect changed algorithms, keys or plaintext. Hash
    // every imported byte and reject added, removed and mutated payloads.
    xmlenc_snapshot::verify();
}

/// Base path for all test fixtures.
fn fixtures_dir() -> &'static Path {
    Path::new("tests/fixtures")
}

#[cfg(feature = "xmlenc")]
#[test]
fn merlin_original_credentials_preserve_published_archive_bytes() {
    // The complete W3C archive is a second, explicit provenance source, not a
    // license to silently repair the separately pinned donor's truncated keys.
    use hex_literal::hex;
    use sha2::Digest as _;
    let expected = [
        (
            "Readme.txt",
            hex!("86d78044ce4efd8f89de8e3224cb6f6746a10f1ddb3b0404cdbd37997974cd4c"),
        ),
        (
            "dh0.p8",
            hex!("308db48973e654f6d468fa8dd36c18d17d5ca5bda51c2c4d2a4efc32f96ebb9a"),
        ),
        (
            "dh1.p8",
            hex!("68d2eb744dd49ef481f7709e29244827dce98dd7ca31b4648b1bb9accd15f11d"),
        ),
        (
            "dsa.p8",
            hex!("c8c9c44c3371a080dd6dc7ecc915c2ed1ef43674f79ba4a73ca2d6f5216c135f"),
        ),
        (
            "ids.p12",
            hex!("542cc21d96b42f92ba3f8069763ce5e75d7979140401bc20a3452bfec77bfa49"),
        ),
        (
            "plaintext.txt",
            hex!("4d99fe60a858c300bb6ae144224449dd1f5b78d82a794a55703e2cac7a056a85"),
        ),
        (
            "rsa.p8",
            hex!("73d6cd69705d0e9aa38804ae08450a181efbe98704d539e935522309d1da1376"),
        ),
    ];
    let directory = fixtures_dir().join("xmlenc/merlin-original-keys");
    assert_eq!(fs::read_dir(&directory).unwrap().count(), expected.len());
    for (name, digest) in expected {
        let bytes = fs::read(directory.join(name)).unwrap();
        assert_eq!(sha2::Sha256::digest(&bytes).as_slice(), digest, "{name}");
    }
}

// ─── Key fixtures ───────────────────────────────────────────────────────────

/// Verify RSA 2048 key triplet (private key, certificate, public key) exists
/// and contains valid PEM markers.
#[test]
fn rsa_2048_key_files_are_valid_pem() {
    let dir = fixtures_dir().join("keys/rsa");
    assert_pem_file(&dir.join("rsa-2048-key.pem"), "PRIVATE KEY");
    assert_pem_file(&dir.join("rsa-2048-cert.pem"), "CERTIFICATE");
    assert_pem_file(&dir.join("rsa-2048-pubkey.pem"), "PUBLIC KEY");
    let encrypted = fs::read_to_string(dir.join("rsa-2048-key-traditional-encrypted.pem"))
        .expect("traditional encrypted RSA key must exist");
    assert!(encrypted.starts_with("-----BEGIN RSA PRIVATE KEY-----\n"));
    assert!(encrypted.contains("Proc-Type: 4,ENCRYPTED\n"));
    assert!(encrypted.contains("DEK-Info: AES-256-CBC,"));
}

/// Verify the OpenSSL-generated traditional DSA fixture and its public key.
#[test]
fn dsa_2048_traditional_key_files_are_valid_pem() {
    let dir = fixtures_dir().join("keys/dsa");
    assert_pem_file(&dir.join("dsa-2048-public.pem"), "PUBLIC KEY");
    let encrypted = fs::read_to_string(dir.join("dsa-2048-key-traditional-encrypted.pem"))
        .expect("traditional encrypted DSA key must exist");
    assert!(encrypted.starts_with("-----BEGIN DSA PRIVATE KEY-----\n"));
    assert!(encrypted.contains("Proc-Type: 4,ENCRYPTED\n"));
    assert!(encrypted.contains("DEK-Info: AES-256-CBC,"));
}

/// Verify RSA 4096 key triplet exists and contains valid PEM markers.
#[test]
fn rsa_4096_key_files_are_valid_pem() {
    let dir = fixtures_dir().join("keys/rsa");
    assert_pem_file(&dir.join("rsa-4096-key.pem"), "PRIVATE KEY");
    assert_pem_file(&dir.join("rsa-4096-cert.pem"), "CERTIFICATE");
    assert_pem_file(&dir.join("rsa-4096-pubkey.pem"), "PUBLIC KEY");
}

/// Verify the RSA expired key triplet used by negative tests exists.
#[test]
fn rsa_expired_key_files_are_valid_pem() {
    let dir = fixtures_dir().join("keys/rsa");
    assert_pem_file(&dir.join("rsa-expired-key.pem"), "PRIVATE KEY");
    assert_pem_file(&dir.join("rsa-expired-cert.pem"), "CERTIFICATE");
    assert_pem_file(&dir.join("rsa-expired-pubkey.pem"), "PUBLIC KEY");
}

/// Verify the revoked-certificate CRL used by chain verification exists.
#[test]
fn rsa_revoked_crl_is_valid_pem() {
    let dir = fixtures_dir().join("keys/rsa");
    assert_pem_file(&dir.join("rsa-2048-cert-revoked-crl.pem"), "X509 CRL");
}

/// Verify EC P-256 key triplet exists and contains valid PEM markers.
#[test]
fn ec_p256_key_files_are_valid_pem() {
    let dir = fixtures_dir().join("keys/ec");
    assert_pem_file(&dir.join("ec-prime256v1-key.pem"), "PRIVATE KEY");
    assert_pem_file(&dir.join("ec-prime256v1-cert.pem"), "CERTIFICATE");
    assert_pem_file(&dir.join("ec-prime256v1-pubkey.pem"), "PUBLIC KEY");
    assert_pem_file(&dir.join("saml-idp-ecdsa-pubkey.pem"), "PUBLIC KEY");
}

/// Verify EC P-384 key triplet exists and contains valid PEM markers.
#[test]
fn ec_p384_key_files_are_valid_pem() {
    let dir = fixtures_dir().join("keys/ec");
    assert_pem_file(&dir.join("ec-prime384v1-key.pem"), "PRIVATE KEY");
    assert_pem_file(&dir.join("ec-prime384v1-cert.pem"), "CERTIFICATE");
    assert_pem_file(&dir.join("ec-prime384v1-pubkey.pem"), "PUBLIC KEY");
}

/// Verify CA chain certificates exist (root CA + intermediate CA2).
#[test]
fn ca_chain_certificates_are_valid_pem() {
    let dir = fixtures_dir().join("keys");
    assert_pem_file(&dir.join("cacert.pem"), "CERTIFICATE");
    assert_pem_file(&dir.join("ca2cert.pem"), "CERTIFICATE");
    assert_pem_file(&dir.join("cakey.pem"), "ENCRYPTED PRIVATE KEY");
    assert_pem_file(&dir.join("ca2key.pem"), "PRIVATE KEY");
}

/// Verify HMAC key exists and is non-empty binary (6 bytes per xmlsec1 test suite).
#[test]
fn hmac_key_is_readable_binary() {
    let path = fixtures_dir().join("keys/hmackey.bin");
    let data = fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    assert_eq!(
        data.len(),
        6,
        "HMAC key should be 6 bytes (xmlsec1 test suite standard)"
    );
    assert!(
        data.iter().any(|&b| b != 0),
        "HMAC key should not be all zeros"
    );
}

// ─── C14N golden files ──────────────────────────────────────────────────────

/// Verify all 28 Merlin C14N golden output files exist (c14n-0.txt through c14n-27.txt)
/// plus the source signature.xml.
#[test]
fn merlin_c14n_three_golden_files_complete() {
    let dir = fixtures_dir().join("c14n/merlin-c14n-three");

    // Source document must exist and be valid XML
    let sig_xml = fs::read_to_string(dir.join("signature.xml")).expect("signature.xml must exist");
    assert!(
        sig_xml.contains("<foo:Root"),
        "signature.xml should contain Merlin's test document root element"
    );

    // All 28 golden output files (c14n-0.txt through c14n-27.txt)
    for i in 0..28 {
        let name = format!("c14n-{i}.txt");
        let path = dir.join(&name);
        assert!(
            path.exists(),
            "missing golden file: {name} (needed for Merlin C14N test vector #{i})"
        );
        // Files may be empty (e.g., c14n-15, c14n-16, c14n-25 — empty XPath selections)
        // but they must exist
    }
}

/// Verify non-empty golden files contain valid XML fragments (basic structure check).
#[test]
fn merlin_c14n_three_non_empty_goldens_are_xml() {
    let dir = fixtures_dir().join("c14n/merlin-c14n-three");

    // c14n-0.txt is a known non-empty golden — should contain XML element
    let c14n_0 = fs::read_to_string(dir.join("c14n-0.txt")).expect("c14n-0.txt must be readable");
    assert!(!c14n_0.is_empty(), "c14n-0.txt should not be empty");
    assert!(
        c14n_0.contains('<'),
        "c14n-0.txt should contain XML elements"
    );
}

/// Verify Merlin exclusive C14N input files exist.
#[test]
fn merlin_exc_c14n_one_input_files_present() {
    let dir = fixtures_dir().join("c14n/merlin-exc-c14n-one");

    let exc_xml =
        fs::read_to_string(dir.join("exc-signature.xml")).expect("exc-signature.xml must exist");
    assert!(
        exc_xml.contains("Signature"),
        "exc-signature.xml should contain a Signature element"
    );

    let exc_tmpl =
        fs::read_to_string(dir.join("exc-signature.tmpl")).expect("exc-signature.tmpl must exist");
    assert!(
        exc_tmpl.contains("Signature"),
        "exc-signature.tmpl should contain a Signature template"
    );
}

/// Verify C14N 1.1 test vector (xml:base fixup input) exists.
#[test]
fn c14n11_xml_base_input_present() {
    let dir = fixtures_dir().join("c14n/c14n11");

    let xml =
        fs::read_to_string(dir.join("xml-base-input.xml")).expect("xml-base-input.xml must exist");
    assert!(
        xml.contains("xml:base"),
        "xml-base-input.xml should contain xml:base attributes for C14N 1.1 testing"
    );
}

// ─── Fixture completeness summary ───────────────────────────────────────────

/// Verify each fixture corpus remains complete.
///
/// Separate assertions prevent a newly added fixture in one corpus from hiding
/// an accidental deletion in another corpus.
#[test]
fn fixture_file_count_matches_expected() {
    let expected = [
        ("keys", 32),
        ("c14n", 41),
        // Complete modern donor key directories add 11 files for each of
        // two EdDSA, three ML-DSA, and six SLH-DSA parameter sets (121 total).
        // Five DSA inputs cover reciprocal 1024/2048/3072-bit signing.
        // All 17 upstream PSS cases include both signed XML and its template.
        // ML-KEM adds six key formats and two DSig inputs for each of three sets.
        // Two alloc-only inputs cover detached and multi-signature documents.
        // Five published DSTU 4145 signatures add one signed original and
        // their provenance note. Upstream's signature-context vectors add one
        // for each of twelve methods, the document with two contexts, and the
        // Ed25519ctx one without its required context.
        // The PTB calibration certificate adds its unsigned and signed forms,
        // and the DCC schema copy its four schemas and their SOURCES listing.
        // The first-key-wins vector adds its signature, template, certificate
        // and key; the absent DigestInfo parameters vectors add two signatures.
        // The EdDSA, ML-DSA and SLH-DSA signatures without a context add 13
        // signatures and their templates, the two DEREncodedKeyValue ones
        // theirs, and two templates sign with a context. The ECDSA signature
        // in ASN.1 framing adds one.
        ("xmldsig", 460),
        ("saml", 2),
        // Complete Merlin, Phaos and Aleksey snapshots, plus shared XDH keys.
        // Agreement recipes additionally need all 66 EC and 12 DHX key files.
        // Completing the 79-file XML Encryption 1.1 snapshot adds 70 files
        // to the nine RSA files retained by the earlier subset.
        // The checksum manifest pins every imported file's contents. Upstream
        // master adds Triple DES key wrap, empty data and KA-Nonce vectors,
        // Base64 CipherReference ones, RSA-OAEP with explicit parameters, an
        // RSA 1.5 key transport and a content key derived by ConcatKDF.
        ("xmlenc", 1097),
    ];

    for (corpus, expected_count) in expected {
        let path = fixtures_dir().join(corpus);
        assert_eq!(
            count_files(&path),
            expected_count,
            "fixture corpus {corpus} changed; verify the change is intentional and update the expected count"
        );
    }
}

#[test]
fn merlin_xmldsig_snapshot_contains_complete_interop_inputs() {
    // These files cover the distinct detached, HMAC, key-resolution, and CRL paths.
    let required = [
        "xmldsig/merlin-xmldsig-twenty-three/signature.xml",
        "xmldsig/merlin-xmldsig-twenty-three/signature-external-dsa.xml",
        "xmldsig/merlin-xmldsig-twenty-three/signature-enveloping-hmac-sha1-80.xml",
        "xmldsig/merlin-xmldsig-twenty-three/signature-retrievalmethod-rawx509crt.xml",
        "xmldsig/merlin-xmldsig-twenty-three/signature-x509-crt-crl.xml",
        "xmldsig/merlin-xmldsig-twenty-three/certs/ca.pem",
        "xmldsig/merlin-xmldsig-twenty-three/certs/balor.der",
        "xmldsig/external-data/xml-stylesheet-2005",
        "xmldsig/external-data/xml-stylesheet-2005.b64",
    ];

    for relative_path in required {
        let path = fixtures_dir().join(relative_path);
        assert!(path.is_file(), "missing Merlin fixture: {}", path.display());
    }
}

#[test]
fn merlin_xmldsig_snapshot_normalizes_non_fixture_donor_artifacts() {
    // The importer removes stale donor prose and gives the historical `-40`
    // vector a local name matching its actual XMLDSig-compliant 80-bit output.
    let dir = fixtures_dir().join("xmldsig/merlin-xmldsig-twenty-three");
    assert!(!dir.join("Readme.txt").exists());
    assert!(!dir.join("signature-enveloping-hmac-sha1-40.xml").exists());
    assert!(!dir.join("signature-enveloping-hmac-sha1-40.tmpl").exists());

    let fixture = fs::read_to_string(dir.join("signature-enveloping-hmac-sha1-80.xml"))
        .expect("normalized Merlin HMAC fixture must be readable");
    assert!(fixture.contains("<HMACOutputLength>80</HMACOutputLength>"));
}

#[test]
fn phaos_xmldsig_snapshot_corrects_hmac_units_in_donor_metadata() {
    // The historical `-40` filenames remain intact, but both documents encode
    // an 80-bit output and the imported README must describe that unit exactly.
    let dir = fixtures_dir().join("xmldsig/phaos-xmldsig-three");
    let readme = fs::read_to_string(dir.join("README.txt"))
        .expect("normalized Phaos README must be readable");
    assert_eq!(
        readme
            .matches("detached 80-bit SHA-1 HMAC signature")
            .count(),
        2
    );
    assert!(!readme.contains("detached 40-byte SHA-1 HMAC signature"));
    assert!(!readme.contains("detached 40 byte SHA-1 HMAC signature"));

    for fixture in [
        "signature-hmac-sha1-40-c14n-comments-detached.xml",
        "signature-hmac-sha1-40-exclusive-c14n-comments-detached.xml",
    ] {
        let xml = fs::read_to_string(dir.join(fixture))
            .unwrap_or_else(|error| panic!("read Phaos fixture {fixture}: {error}"));
        assert!(xml.contains("<dsig:HMACOutputLength>80</dsig:HMACOutputLength>"));
    }
}

// ─── Helpers ────────────────────────────────────────────────────────────────

/// Assert that a file exists and contains the expected PEM header marker.
fn assert_pem_file(path: &Path, expected_marker: &str) {
    let content = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("cannot read PEM file {}: {e}", path.display()));

    let begin_marker = format!("-----BEGIN {expected_marker}-----");
    let end_marker = format!("-----END {expected_marker}-----");

    assert!(
        content.contains(&begin_marker),
        "{} should contain '{begin_marker}' but got:\n{}",
        path.display(),
        &content[..content.len().min(200)]
    );
    assert!(
        content.contains(&end_marker),
        "{} should contain '{end_marker}'",
        path.display()
    );
}

/// Recursively count files in a directory. Panics on I/O errors
/// so missing/unreadable fixtures produce a clear diagnostic.
fn count_files_recursive(dir: &Path, count: &mut usize) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("cannot read directory {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("cannot read entry in {}: {e}", dir.display()));
        let path = entry.path();
        if path.is_dir() {
            count_files_recursive(&path, count);
        } else {
            *count += 1;
        }
    }
}

fn count_files(dir: &Path) -> usize {
    let mut count = 0;
    count_files_recursive(dir, &mut count);
    count
}
