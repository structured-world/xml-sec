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
fn a_value_the_reader_cannot_compare_stays_unchecked() {
    // A selector the reader refuses for its content is no resource failure:
    // the comparison is unavailable, never an error and never a mismatch.
    let unreadable = ParseError::InvalidStructure("not a distinguished name".into());
    assert_eq!(
        settled(Err(unreadable)).ok(),
        Some(KeyInfoEntryComparison::Unchecked)
    );
}
