//! An algorithm the policy refuses says something about the document, also
//! where a certificate status or a timestamp token uses it.

use alloc::{boxed::Box, sync::Arc};

use structured_asn1::memory::{Memory, MemoryAccount};
use structured_asn1::{Parser, Span};
use structured_cms::ess;
use structured_cms::signed::SignedData;
use structured_cms::timestamp::{AuthorityError, AuthoritySource, RecognitionError};

use super::*;

fn algorithm() -> CmsProviderError {
    CmsProviderError::Policy(PolicyViolation::Algorithm {
        operation: "verification",
        algorithm: "http://www.w3.org/2000/09/xmldsig#sha1".into(),
    })
}

fn limit() -> CmsProviderError {
    CmsProviderError::Policy(PolicyViolation::ResourceLimitExceeded {
        resource: "certificates",
        maximum: 1,
    })
}

fn spent() -> CmsProviderError {
    CmsProviderError::Resource(MemoryError::WorkExceeded)
}

fn status(cause: CmsProviderError) -> ValidationError {
    ValidationError::Status(Box::new(StatusError::Digest(cause)))
}

fn signing_certificate(cause: CmsProviderError) -> Fault {
    let span = Span {
        start: 0,
        length: 1,
    };
    information(&InfoCheckError::Ess(ess::BindingError::Digest {
        span,
        source: digest::DigestError::Callback(cause),
    }))
}

#[test]
fn an_account_spent_on_a_tokens_authority_or_extensions_is_named() {
    // Reading any CMS value takes work, and this account has none.
    let spent = || {
        let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 10, 0)));
        let read = SignedData::read(&Parser::der(memory), &[0x30, 0], 0).map(|_| ());
        read.expect_err("no work to read it with")
    };
    for error in [
        InfoCheckError::Authority(AuthorityError {
            source: AuthoritySource::Certificate,
            cause: spent(),
        }),
        InfoCheckError::Recognition(RecognitionError::Processing(spent())),
    ] {
        assert_eq!(
            information(&error),
            Fault::Account(MemoryError::WorkExceeded),
            "{error:?}"
        );
    }
}

#[test]
fn a_refused_hash_of_a_status_is_the_documents() {
    assert!(status(algorithm()).is_document_fault());
    assert!(!status(limit()).is_document_fault());
    let refused = status(spent());
    assert!(!refused.is_document_fault());
    assert_eq!(refused.account_refusal(), Some(MemoryError::WorkExceeded));
}

#[test]
fn a_refused_hash_of_a_tokens_certificate_is_the_documents() {
    assert_eq!(signing_certificate(algorithm()), Fault::Document);
    assert_eq!(signing_certificate(limit()), Fault::Operation);
    assert_eq!(
        signing_certificate(spent()),
        Fault::Account(MemoryError::WorkExceeded)
    );
}
