//! One publication: one verified session, in which its signature is decided and
//! its content read.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use structured_asn1::memory::{MemoryError, OwnedText, OwnedVec, Work};
use structured_xades::trusted_list::profile::{self, Structure};
use structured_xades::xml::{Access, AccessError, ChildError, Xml};
use xml_sec::XmlDocument;
use xml_sec::document::NodeIdentity;
use xml_sec::error::account_refusal;
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, DsigStatus, KeyResolverConfig, VerificationRequest,
    VerifiedSession, VerifyContext, compute_digest_with_provider, with_verified_request,
};
use xml_sec_xades::{
    Conditions, Document, TrustedAnchor, ValidationPolicy, decide, refusal_finding,
};

use super::{Refusal, UpdateError};
use crate::format::Operation;
use crate::temporal::{Instant, LeapTable};
use crate::trusted_list::{self, Content, Fault, TrustedList};
use crate::xades::validate::{incomplete, own_failure, policy_at, searched, stopped};
use crate::xades::{XADES, Xades};
use crate::{AnchorRecognition, Decision, Error, TrustRecognition, Utc};

/// What is the same for every publication of one update.
#[derive(Clone, Copy)]
pub(super) struct Context<'i> {
    pub(super) format: &'i Xades,
    pub(super) utc: &'i Utc,
    pub(super) now: Instant,
}

/// The certificates one of which has to have signed a publication.
#[derive(Clone, Copy)]
pub(super) enum Signers<'c> {
    /// Those the list names for itself. `known` may complete a signature that
    /// only refers to its certificate.
    Own { known: &'c [Vec<u8>] },
    /// Those the publication `by` names.
    Named {
        certificates: &'c [OwnedVec<u8>],
        by: &'c str,
    },
}

/// Whether `certificates` has `signer` itself. One it issued does not count.
pub(super) fn names<W: Work>(
    certificates: impl IntoIterator<Item = impl AsRef<[u8]>>,
    signer: &[u8],
    work: &W,
) -> Result<bool, MemoryError> {
    for certificate in certificates {
        let certificate = certificate.as_ref();
        if certificate.len() == signer.len() {
            work.charge_work(signer.len() as u64)?;
            if certificate == signer {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The SHA-256 digest of `bytes`.
pub(super) fn digest<W: Work>(
    context: Context<'_>,
    bytes: &[u8],
    work: &W,
) -> Result<[u8; 32], Error> {
    work.charge_work(bytes.len() as u64)?;
    let provider = &*context.format.provider;
    let digest =
        compute_digest_with_provider(provider, DigestAlgorithm::Sha256, bytes, work.memory());
    let digest = digest.map_err(|error| match account_refusal(&error) {
        Some(refusal) => Error::Resource(refusal),
        None => Error::Incomplete {
            format: XADES,
            cause: Box::new(error),
        },
    })?;
    (*digest)
        .try_into()
        .map_err(|_| Error::Invalid("the provider's SHA-256 digest is not 32 bytes"))
}

/// Why a publication was not read.
enum Stop {
    Error(Error),
    Refused(Refusal),
    /// The signature at this position failed for a reason that says nothing
    /// about it. The session holds the cause.
    Signature(usize),
}

impl<E: Into<Error>> From<E> for Stop {
    fn from(error: E) -> Self {
        Self::Error(error.into())
    }
}

impl From<Fault> for Stop {
    fn from(fault: Fault) -> Self {
        Self::Refused(match fault {
            Fault::Resource(refusal) => return refusal.into(),
            Fault::Uncovered => Refusal::SignatureForm,
            Fault::Malformed => Refusal::Malformed,
            Fault::Critical => Refusal::CriticalExtension,
            Fault::Unreadable(cause) => Refusal::Unreadable(cause),
        })
    }
}

/// Read the publication at `location`, whose digest is `sha256`, and require
/// that one of `signers` signed it.
pub(super) fn publication<W: Work>(
    context: Context<'_>,
    (location, bytes, sha256): (&str, &[u8], [u8; 32]),
    signers: Signers<'_>,
    operation: &Operation<'_, W>,
) -> Result<Arc<TrustedList>, UpdateError> {
    let refused = |reason| UpdateError::refused(location, reason);
    let work = operation.work();
    let policy = policy_at(&context.format.policy, context.now);
    operation.checkpoint()?;
    work.charge_work(bytes.len() as u64)?;
    let document = XmlDocument::parse_bytes_with_policy(bytes, &**policy.verification())
        .map_err(|cause| refused(Refusal::Unreadable(Box::new(cause))))?;
    let (lookup_certs, _held) = match signers {
        Signers::Own { known } => searched(known.iter().map(Vec::as_slice), work)?,
        Signers::Named { certificates, .. } => searched(certificates.iter().map(|c| &**c), work)?,
    };
    let resolver = DefaultKeyResolver::new(KeyResolverConfig {
        lookup_certs,
        ..KeyResolverConfig::default()
    });
    let verification = VerifyContext::new()
        .shared_policy(Arc::clone(policy.verification()))
        .provider(&*context.format.provider)
        .key_resolver(&resolver);
    operation.checkpoint()?;
    let read = with_verified_request(
        &document,
        &verification,
        &VerificationRequest::default(),
        work,
        |session| {
            let reading = Publication {
                context,
                policy: &policy,
                location,
                signers,
            };
            Ok(match reading.read(&session) {
                Ok(read) => Ok(read),
                Err(Stop::Error(error)) => Err(error.into()),
                Err(Stop::Refused(reason)) => Err(refused(reason)),
                Err(Stop::Signature(position)) => Err(own_failure(session, position).into()),
            })
        },
    );
    let (list, signed_by) = read.map_err(incomplete)??;
    Ok(Arc::new(TrustedList {
        location: OwnedText::try_from_str(location, work.memory())?,
        sha256,
        signer: signed_by,
        content: list,
    }))
}

/// A publication in the session that verified its signature.
struct Publication<'p> {
    context: Context<'p>,
    policy: &'p ValidationPolicy,
    location: &'p str,
    signers: Signers<'p>,
}

impl Publication<'_> {
    /// The content and the certificate that signed it.
    fn read<W: Work>(
        &self,
        session: &VerifiedSession<'_, '_, '_, W>,
    ) -> Result<(Content, OwnedVec<u8>), Stop> {
        let (position, signature, covers) = list_signature(session)?;
        let status = match session.evidence().signatures()[position].result() {
            Ok(result) => result.status,
            Err(error) => {
                let finding = refusal_finding(error).ok_or(Stop::Signature(position))?;
                return Err(refusal(Decision::Finding(finding)));
            }
        };
        if !matches!(status, DsigStatus::Valid) {
            // Nothing it covers is known to be what was signed, so only the
            // decision is of interest.
            let (decision, _) = self.decide(session, signature, &[])?;
            return Err(refusal(decision));
        }
        if !covers {
            return Err(Stop::Refused(Refusal::SignatureForm));
        }
        let content = trusted_list::read(session, signature)?;
        let (named, by) = match self.signers {
            // TS 119 615 PRO-4.1.4-10: a LOTL names its own signers, so what
            // it says is read before its signer can be looked for among them.
            Signers::Own { .. } => match own_pointer(&content) {
                Some(pointer) => (&*pointer.certificates, self.location),
                None => return Err(Stop::Refused(Refusal::AnotherList)),
            },
            Signers::Named { certificates, by } => (certificates, by),
        };
        let (decision, signer) = self.decide(session, signature, named)?;
        let Some(signer) = signer else {
            return Err(refusal(decision));
        };
        if !names(
            named.iter().map(|each| &**each),
            &signer,
            session.execution(),
        )? {
            return Err(Stop::Refused(Refusal::Signer {
                by: String::from(by),
            }));
        }
        if decision != Decision::Passed {
            return Err(refusal(decision));
        }
        Ok((content, signer))
    }

    /// The decision on `signature` with `anchors` directly trusted, and the
    /// certificate that signed.
    fn decide<W: Work>(
        &self,
        session: &VerifiedSession<'_, '_, '_, W>,
        signature: NodeIdentity,
        anchors: &[OwnedVec<u8>],
    ) -> Result<(Decision, Option<OwnedVec<u8>>), Error> {
        let memory = session.execution().memory();
        let mut trusted = memory.vector();
        trusted.try_reserve_exact(anchors.len())?;
        for certificate in anchors {
            trusted.try_push(TrustedAnchor {
                certificate,
                recognition: AnchorRecognition {
                    current: TrustRecognition::Recognized,
                    over_interval: TrustRecognition::Recognized,
                },
                recognized_in_past: true,
                sunset: None,
            })?;
        }
        let utc: LeapTable<'_> = self.context.utc.table()?;
        let conditions = Conditions {
            now: self.context.now,
            utc: &utc,
            anchors: &trusted,
            certificates: &[],
            accuracies: &[],
            responders: &[],
            crls: &[],
            responses: &[],
        };
        let decided = decide(session, signature, self.policy, &conditions, |found| {
            let signer = found.signer().map(|signer| {
                let mut copied = memory.vector();
                copied.try_extend_from_slice(signer)?;
                Ok::<_, MemoryError>(copied)
            });
            Ok::<_, MemoryError>((found.decision(), signer.transpose()?))
        });
        Ok(decided.map_err(stopped)??)
    }
}

fn refusal(decision: Decision) -> Stop {
    Stop::Refused(Refusal::Signature(decision))
}

/// What a LOTL says of itself among the lists it points to.
pub(super) fn own_pointer(content: &Content) -> Option<&trusted_list::Pointer> {
    let mut pointers = content.pointers.iter();
    pointers.find(|pointer| super::update::points_to(pointer, super::update::LOTL_TYPE))
}

/// The signature of the list, by its position in the session: the one that is
/// a child of the root. Also whether it has the form of TS 119 612 §B.1.0 and
/// covers the list.
fn list_signature<W: Work>(
    session: &VerifiedSession<'_, '_, '_, W>,
) -> Result<(usize, NodeIdentity, bool), Stop> {
    let document = Document::new(session);
    let access = Access::new(&document, document.snapshot(), session.execution());
    let root = session.view().root_element();
    let mut found = None;
    for (position, entry) in session.evidence().signatures().iter().enumerate() {
        let signature = entry.identity();
        let report = match profile::check(&access, root, signature, None) {
            Ok(report) => report,
            Err(profile::Error::Structure {
                kind: Structure::Signature,
                ..
            }) => continue,
            Err(
                profile::Error::Access(error) | profile::Error::Child(ChildError::Access(error)),
            ) => {
                return Err(unread(error));
            }
            Err(_) => return Err(Stop::Refused(Refusal::Malformed)),
        };
        let covers = report.matches_b_1_0() && report.has_usable_coverage();
        // The schema of the list has room for one.
        if found.replace((position, signature, covers)).is_some() {
            return Err(Stop::Refused(Refusal::Malformed));
        }
    }
    found.ok_or(Stop::Refused(Refusal::SignatureForm))
}

fn unread(error: AccessError<xml_sec_xades::Error, NodeIdentity>) -> Stop {
    Fault::from(error).into()
}
