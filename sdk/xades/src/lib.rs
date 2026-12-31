//! The `XAdES` format of the signature SDK.
//!
//! [`Xades`] recognizes XML documents and validates their XML signatures, with
//! `XAdES` properties or without, by the process of ETSI EN 319 102-1. The
//! validation is that of `xml-sec-xades` on one verified session of `xml-sec`;
//! this crate selects its inputs and copies its facts into the shared report.
//!
//! An application uses it through the `signature-sdk` crate.
//!
//! Nothing is fetched, and no clock is read.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod baseline;
mod coverage;
mod signature;
mod validate;

use alloc::boxed::Box;
use alloc::sync::Arc;

use signature_sdk_contracts::ades::{Context, Report};
use signature_sdk_contracts::memory::Work;
use signature_sdk_contracts::{
    BoxedDocument, Document, Error, Format, FormatId, Operation, Recognition, Request,
};
use xml_sec::XmlDocument;
use xml_sec_xades::AlgorithmConstraints;

pub use xml_sec::policy::{PolicyProfile, VerificationPolicy};
pub use xml_sec::provider::CryptoProvider;
#[cfg(feature = "rustcrypto")]
pub use xml_sec::provider::RustCryptoProvider;

use xml_sec::policy::{
    PolicyCompileContext, PolicyCompiler, SignatureConstraints, VerificationTrustMode,
};

/// The name of this format.
pub const XADES: FormatId = FormatId::new("xades");

/// The `XAdES` format under one policy.
///
/// The policy decides which algorithms, keys, transforms, vocabularies and
/// document sizes are admitted. Trust is decided by the validation process
/// from the context of each call, never by the policy.
pub struct Xades {
    provider: Arc<dyn CryptoProvider>,
    policy: Arc<VerificationPolicy>,
    algorithms: AlgorithmConstraints,
}

impl Xades {
    /// The format under a named policy `profile`.
    ///
    /// Signed objects outside the document are admitted: their bytes come from
    /// the caller alone.
    ///
    /// # Errors
    /// [`Error::Incomplete`] when `provider` cannot carry out the profile.
    pub fn new(provider: Arc<dyn CryptoProvider>, profile: PolicyProfile) -> Result<Self, Error> {
        let compiled = PolicyCompiler::new(profile, &*provider, None)
            .and_then(|compiler| {
                compiler.compile(&PolicyCompileContext {
                    external_resources: true,
                    target_evidence: true,
                })
            })
            .map_err(|cause| Error::Incomplete {
                format: XADES,
                cause: Box::new(cause),
            })?;
        let Some(policy) = compiled.verification() else {
            return Err(Error::Invalid("the policy profile does not verify"));
        };
        let mut policy = policy.clone();
        policy.uris.references = policy.uris.references.with_external_locations(true, true);
        Self::with_policy(provider, policy)
    }

    /// The format under the caller's own `policy`.
    ///
    /// Its rules of trust and of signature profiles are not used: the
    /// validation process judges every path against the trust anchors of the
    /// context and reports the baseline level.
    ///
    /// # Errors
    /// [`Error::Incomplete`] when the policy contradicts itself.
    pub fn with_policy(
        provider: Arc<dyn CryptoProvider>,
        mut policy: VerificationPolicy,
    ) -> Result<Self, Error> {
        policy.signature_constraints = SignatureConstraints::General;
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        policy.key_trust.verify_x509_chains = false;
        policy.validate().map_err(|cause| Error::Incomplete {
            format: XADES,
            cause: Box::new(cause),
        })?;
        Ok(Self {
            algorithms: AlgorithmConstraints::from_policy(&policy),
            policy: Arc::new(policy),
            provider,
        })
    }
}

/// An XML document that was read.
struct Read<'d> {
    format: &'d Xades,
    document: XmlDocument,
}

impl<W: Work> Format<W, Context, Report> for Xades {
    fn id(&self) -> FormatId {
        XADES
    }

    /// The parser has its own limits, those of the policy; the account of the
    /// operation is charged one unit of work for each byte before it runs.
    fn recognize<'d>(
        &'d self,
        input: &'d [u8],
        operation: &Operation<'_, W>,
    ) -> Result<Recognition<BoxedDocument<'d, W, Context, Report>>, Error> {
        if !begins_as_xml(input) {
            return Ok(Recognition::No);
        }
        operation.work().charge_work(input.len() as u64)?;
        operation.checkpoint()?;
        Ok(
            match XmlDocument::parse_bytes_with_policy(input, &*self.policy) {
                Ok(document) => Recognition::Recognized(Box::new(Read {
                    format: self,
                    document,
                })),
                Err(cause) => Recognition::Unreadable(Box::new(cause)),
            },
        )
    }
}

impl<W: Work> Document<W, Context, Report> for Read<'_> {
    fn validate(
        &self,
        context: &Context,
        request: &Request<'_>,
        operation: &Operation<'_, W>,
    ) -> Result<Report, Error> {
        validate::document(self.format, &self.document, context, request, operation)
    }
}

/// Whether the first character after white space can only begin XML, in one of
/// the encodings a parser detects without being told (XML 1.0 Appendix F.1).
fn begins_as_xml(input: &[u8]) -> bool {
    let is_space = |unit: u16| matches!(unit, 0x20 | 0x09 | 0x0A | 0x0D);
    let markup = u16::from(b'<');
    let first = |unit: fn([u8; 2]) -> u16, skip: usize| {
        input[skip..]
            .as_chunks()
            .0
            .iter()
            .map(|pair| unit(*pair))
            .find(|unit| !is_space(*unit))
    };
    match input {
        [0xFF, 0xFE, ..] => first(u16::from_le_bytes, 2) == Some(markup),
        [0xFE, 0xFF, ..] => first(u16::from_be_bytes, 2) == Some(markup),
        [_, 0, ..] => first(u16::from_le_bytes, 0) == Some(markup),
        [0, _, ..] => first(u16::from_be_bytes, 0) == Some(markup),
        _ => {
            let text = input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(input);
            text.iter().find(|byte| !is_space(u16::from(**byte))) == Some(&b'<')
        }
    }
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(test)]
mod tests;
