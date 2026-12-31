//! The `XAdES` format: XML signatures, with `XAdES` properties or without.
//!
//! [`Xades`] recognizes XML documents and validates their signatures by the
//! process of ETSI EN 319 102-1. The validation is that of `xml-sec-xades` on
//! one verified session of `xml-sec`; this module selects its inputs and
//! copies its facts into the report. [`XadesPolicy`] is where an application
//! changes what the format admits.

mod baseline;
mod coverage;
mod signature;
mod validate;

use alloc::boxed::Box;
use alloc::sync::Arc;

use structured_asn1::memory::{MemoryError, Work};
use xml_sec::XmlDocument;
use xml_sec_xades::AlgorithmConstraints;

pub use xml_sec::policy::{PolicyProfile, VerificationPolicy};
pub use xml_sec::provider::CryptoProvider;
#[cfg(feature = "rustcrypto")]
pub use xml_sec::provider::RustCryptoProvider;

use crate::format::{BoxedDocument, Document, Format, FormatId, Operation, Recognition, Request};
use crate::{Constraints, Error, Report, Trust};
use xml_sec::policy::{
    PolicyCompileContext, PolicyCompiler, SignatureConstraints, VerificationTrustMode,
};

/// The name of this format.
pub const XADES: FormatId = FormatId::new("xades");

/// Everything [`Xades`] decides by, but for trust, which is of each validator.
#[derive(Debug, Clone)]
pub struct XadesPolicy {
    /// Which algorithms, keys, transforms, vocabularies and document sizes are
    /// admitted.
    ///
    /// Its rules of trust and of signature profiles are not used: the
    /// validation process judges every path against the validator's trust
    /// anchors, and the report states the baseline level.
    pub verification: VerificationPolicy,
    /// What the validation process requires beyond that.
    pub constraints: Constraints,
}

impl XadesPolicy {
    /// The policy a named `profile` stands for, without further constraints.
    ///
    /// Signed objects outside the document are admitted: their bytes come from
    /// the caller alone.
    ///
    /// # Errors
    /// [`Error::Incomplete`] when `provider` cannot carry out the profile.
    pub fn from_profile(
        provider: &dyn CryptoProvider,
        profile: PolicyProfile,
    ) -> Result<Self, Error> {
        let compiled = PolicyCompiler::new(profile, provider, None)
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
        let Some(verification) = compiled.verification() else {
            return Err(Error::Invalid("the policy profile does not verify"));
        };
        let mut verification = verification.clone();
        verification.uris.references = verification
            .uris
            .references
            .with_external_locations(true, true);
        Ok(Self {
            verification,
            constraints: Constraints::default(),
        })
    }
}

/// The `XAdES` format under one policy, fixed when it is made.
pub struct Xades {
    provider: Arc<dyn CryptoProvider>,
    policy: Arc<VerificationPolicy>,
    algorithms: AlgorithmConstraints,
    constraints: Constraints,
}

impl Xades {
    /// The format under `policy`.
    ///
    /// # Errors
    /// [`Error::Incomplete`] when the policy contradicts itself, or when it
    /// has a period it is authorized for and the host clock is outside it.
    pub fn new(provider: Arc<dyn CryptoProvider>, policy: XadesPolicy) -> Result<Self, Error> {
        let XadesPolicy {
            verification: mut policy,
            constraints,
        } = policy;
        policy.signature_constraints = SignatureConstraints::General;
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        policy.key_trust.verify_x509_chains = false;
        // Reads the host clock for a policy with an authorized period, and is
        // meant to: whether an exception is still authorized is a question
        // about today. Asked at the caller's validation time, an expired one
        // would come back with any earlier date.
        policy.validate().map_err(|cause| Error::Incomplete {
            format: XADES,
            cause: Box::new(cause),
        })?;
        Ok(Self {
            algorithms: AlgorithmConstraints::from_policy(&policy),
            policy: Arc::new(policy),
            constraints,
            provider,
        })
    }
}

/// An XML document that was read.
struct Read<'d> {
    format: &'d Xades,
    document: XmlDocument,
}

impl<W: Work> Format<W> for Xades {
    fn id(&self) -> FormatId {
        XADES
    }

    /// The parser has its own limits, those of the policy; the account of the
    /// operation is charged one unit of work for each byte before it runs.
    fn recognize<'d>(
        &'d self,
        input: &'d [u8],
        operation: &Operation<'_, W>,
    ) -> Result<Recognition<BoxedDocument<'d, W>>, Error> {
        if !begins_as_xml(input, operation.work())? {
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

impl<W: Work> Document<W> for Read<'_> {
    fn validate(
        &self,
        trust: &Trust,
        request: &Request<'_>,
        operation: &Operation<'_, W>,
    ) -> Result<Report, Error> {
        validate::document(self.format, &self.document, trust, request, operation)
    }
}

/// How many bytes of white space are paid for at once.
const BLOCK: usize = 64;

/// The number one code unit stands for.
type ReadUnit = fn(&[u8]) -> u32;

/// Whether the first character after white space can only begin XML, in one of
/// the encodings a parser detects without being told (XML 1.0 Appendix F.1).
fn begins_as_xml<W: Work>(input: &[u8], work: &W) -> Result<bool, MemoryError> {
    let little = |unit: &[u8]| {
        unit.iter()
            .rev()
            .fold(0, |sum, byte| sum << 8 | u32::from(*byte))
    };
    let big = |unit: &[u8]| unit.iter().fold(0, |sum, byte| sum << 8 | u32::from(*byte));
    // UTF-32 first: its little-endian mark begins with that of UTF-16.
    let (mark, width, read): (usize, usize, ReadUnit) = match input {
        [0xFF, 0xFE, 0, 0, ..] => (4, 4, little),
        [0, 0, 0xFE, 0xFF, ..] => (4, 4, big),
        [0xFF, 0xFE, ..] => (2, 2, little),
        [0xFE, 0xFF, ..] => (2, 2, big),
        [0xEF, 0xBB, 0xBF, ..] => (3, 1, big),
        [_, 0, 0, 0, ..] => (0, 4, little),
        [0, 0, 0, _, ..] => (0, 4, big),
        [_, 0, ..] => (0, 2, little),
        [0, _, ..] => (0, 2, big),
        _ => (0, 1, big),
    };
    for block in input[mark..].chunks(BLOCK) {
        work.charge_work(block.len() as u64)?;
        let characters = block.chunks_exact(width).map(read);
        let mut content = characters.filter(|unit| !matches!(unit, 0x20 | 0x09 | 0x0A | 0x0D));
        if let Some(first) = content.next() {
            return Ok(first == u32::from(b'<'));
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests;
