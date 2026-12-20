use super::*;
use crate::policy::{PolicyViolation, resource_name};

#[test]
fn a_spent_x509_allowance_is_no_statement_about_the_value() {
    // X.509 processing reports a spent work or workspace allowance as a
    // policy violation. That says nothing about the written value, so it
    // must stay an error rather than read as an unchecked comparison.
    for resource in [
        resource_name::X509_WORK,
        resource_name::X509_WORKSPACE_BYTES,
    ] {
        let spent = ParseError::Policy(PolicyViolation::ResourceLimitExceeded {
            resource,
            maximum: 1,
        });
        assert!(
            settled(Err(spent)).is_err(),
            "{resource} exhaustion became an answer"
        );
    }
}

#[test]
fn a_provider_out_of_storage_is_no_statement_about_the_value() {
    // A digest provider that runs out of storage, or cannot represent the
    // capacity, refused the work; that is no answer about the written value.
    use crate::provider::ProviderError;
    use structured_asn1::memory::MemoryError;
    for reason in [MemoryError::OutOfMemory, MemoryError::CapacityOverflow] {
        let refused = ParseError::Provider(ProviderError::Resource(reason));
        assert!(
            settled(Err(refused)).is_err(),
            "{reason:?} became an answer"
        );
    }
}

#[test]
fn key_conversion_reserves_every_encoding_it_keeps_alive() {
    // Converting an RSAKeyValue keeps its PKCS#1 encoding alive while the
    // SubjectPublicKeyInfo around it is written; the PKCS#1 encoding is the
    // shorter of the two, so the peak is below twice the final encoding.
    let value = crate::xmldsig::KeyValueInfo::Rsa {
        modulus: vec![0xc5; 256],
        exponent: vec![1, 0, 1],
    };
    let spki = value
        .to_spki_der()
        .expect("a 2048-bit RSA key value converts");
    let reserved = conversion_storage(&RetainedMaterial::KeyValue(value))
        .expect("the reservation is representable");
    assert!(
        reserved >= 2 * spki.len(),
        "reserved {reserved} bytes for two encodings of {} bytes",
        spki.len()
    );
}

#[test]
fn a_value_the_reader_cannot_compare_stays_unchecked() {
    // A selector the reader refuses for its content is no resource failure:
    // the comparison is unavailable, never an error and never a mismatch.
    let unreadable = ParseError::InvalidStructure("not a distinguished name".into());
    assert_eq!(
        settled(Err(unreadable)).ok(),
        Some(KeyInfoEntryComparison::Unchecked)
    );
}
