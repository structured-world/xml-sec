//! Original execution facts retained only by scoped verification.

use super::{
    Cell, DigestAlgorithm, DocumentView, DsigError, KeyInfo, KeyInfoOrigin, KeyInfoReading, Node,
    NodeId, NodeIdentity, OperationExecutionContext, RefCell, Reference, ReferenceProcessingError,
    ReferenceSet, SignatureAlgorithm, SourceOrigin, UriReferenceResolver,
    VerificationOperationBudgets, VerifyingKey, XMLDSIG_NS,
};
use crate::xmldsig::DigestOutput;
use crate::xmldsig::parse::{KeyInfoSource, KeyValueInfo, SignedInfo};
use crate::xmldsig::transforms::ReferenceDigest;
use alloc::{string::String, vec::Vec};
use structured_asn1::memory::{MemoryError, MemoryReservation, OwnedMap, OwnedVec, Work};

/// Original parsed method, not a reconstruction from an algorithm URI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectedSignatureMethod {
    /// Original `SignatureMethod` node, including document generation.
    pub identity: NodeIdentity,
    /// Parsed signature algorithm, including effective RSA-PSS parameters.
    pub algorithm: SignatureAlgorithm,
    /// Whether it carries a nonempty RFC 8032 context. One URI names pure
    /// Ed448 with and without one.
    pub has_context: bool,
}

pub(super) trait VerificationCapture {
    /// Whether [`Self::key_info`] keeps the candidates, so verification tracks
    /// each source's element while materializing `KeyInfo`.
    const RETAINS_KEY_INFO: bool = false;

    fn verify(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        key: &dyn VerifyingKey,
        input: crate::provider::SignatureVerificationInput<'_>,
    ) -> Result<bool, DsigError> {
        // The receipt entry point carries the input's certificate session to
        // a provider that reads key material itself; nothing is observed.
        provider.verify_with_key_receipt(key, input, &mut |_| Ok(()))
    }
    fn method(
        &self,
        _view: DocumentView<'_>,
        _node: Node<'_, '_>,
        _signed_info: &SignedInfo,
    ) -> Result<(), MemoryError> {
        Ok(())
    }
    fn admit_digest(
        &self,
        _reference: Option<NodeId>,
        _algorithm: DigestAlgorithm,
    ) -> Result<(), MemoryError> {
        Ok(())
    }
    fn computed_digest(&self, _reference: Option<NodeId>) -> Result<(), MemoryError> {
        Ok(())
    }
    /// What the digest of a Reference is, whether or not it is the signed one.
    fn digest_value(&self, _set: ReferenceSet, _index: usize, _digest: &DigestOutput) {}
    /// The signature verified, and with it these References of its
    /// `SignedInfo`, none of which was dereferenced yet.
    fn authenticated(
        &self,
        _references: &[Reference],
        _resolver: &UriReferenceResolver<'_>,
        _budgets: &VerificationOperationBudgets<'_>,
    ) -> Result<(), DsigError> {
        Ok(())
    }
    /// The digest of a Reference whose content the resolver's document does
    /// not hold.
    fn streamed_digest(
        &self,
        _set: ReferenceSet,
        _index: usize,
    ) -> Option<Result<ReferenceDigest, ReferenceProcessingError>> {
        None
    }
    /// The authenticated Signature's `KeyInfo` as key selection consumed it,
    /// then the hints external `KeyInfo` documents left unread. `origins` and
    /// `unread` are filled only when [`Self::RETAINS_KEY_INFO`] is set.
    fn key_info(
        &self,
        _view: DocumentView<'_>,
        _reading: KeyInfoReading,
        _key_info: Option<KeyInfo>,
        _origins: Option<Vec<SourceOrigin>>,
        _unread: Vec<(KeyInfoSource, Option<SourceOrigin>)>,
    ) -> Result<(), MemoryError> {
        Ok(())
    }
}

impl VerificationCapture for () {}

/// Key material a verified Signature's `KeyInfo` offered, moved from parsing.
pub(super) enum RetainedMaterial {
    Certificate(Vec<u8>),
    KeyValue(KeyValueInfo),
    SubjectPublicKeyInfo(Vec<u8>),
    Unmaterialized {
        uri: String,
        resource_type: Option<String>,
    },
}

impl RetainedMaterial {
    /// Heap bytes this material keeps alive.
    pub(super) fn capacity(&self) -> Result<usize, MemoryError> {
        fn sum(sizes: &[usize]) -> Result<usize, MemoryError> {
            sizes.iter().try_fold(0usize, |total, size| {
                total
                    .checked_add(*size)
                    .ok_or(MemoryError::CapacityOverflow)
            })
        }
        let vector = |value: &Option<Vec<u8>>| value.as_ref().map_or(0, Vec::capacity);
        match self {
            Self::Certificate(der) | Self::SubjectPublicKeyInfo(der) => Ok(der.capacity()),
            Self::KeyValue(KeyValueInfo::Rsa { modulus, exponent }) => {
                sum(&[modulus.capacity(), exponent.capacity()])
            }
            Self::KeyValue(KeyValueInfo::Dsa { p, q, g, y }) => {
                sum(&[vector(p), vector(q), vector(g), y.capacity()])
            }
            Self::KeyValue(KeyValueInfo::Dh {
                p,
                q,
                generator,
                public,
                seed,
                pgen_counter,
            }) => sum(&[
                vector(p),
                vector(q),
                vector(generator),
                public.capacity(),
                vector(seed),
                vector(pgen_counter),
            ]),
            Self::KeyValue(KeyValueInfo::Ec {
                curve_oid,
                public_key,
            }) => sum(&[curve_oid.capacity(), public_key.capacity()]),
            Self::KeyValue(KeyValueInfo::Unsupported {
                namespace,
                local_name,
            }) => sum(&[
                namespace.as_ref().map_or(0, String::capacity),
                local_name.capacity(),
            ]),
            Self::KeyValue(KeyValueInfo::InvalidEcKeyValue) => Ok(0),
            Self::Unmaterialized { uri, resource_type } => sum(&[
                uri.capacity(),
                resource_type.as_ref().map_or(0, String::capacity),
            ]),
        }
    }
}

/// One candidate with the reservation accounting for its moved material.
/// Fields drop in order: the material is freed before its charge is released.
pub(super) struct RetainedCandidate {
    pub(super) origin: KeyInfoOrigin,
    pub(super) material: RetainedMaterial,
    _reservation: MemoryReservation,
}

/// The value of one `X509Data` entry of this document, moved from parsing.
/// A certificate is held once, by its candidate.
pub(super) enum RetainedEntryValue {
    /// Index of the certificate in [`RetainedKeyInfo::candidates`].
    Certificate(usize),
    SubjectName(String, crate::policy::X509NameSyntax),
    IssuerSerial {
        issuer: String,
        serial: String,
        syntax: crate::policy::X509NameSyntax,
    },
    SubjectKeyIdentifier(Vec<u8>),
    Digest {
        algorithm: String,
        value: Vec<u8>,
    },
    /// A CRL names no certificate, so its bytes are not kept.
    Crl,
}

impl RetainedEntryValue {
    /// Heap bytes this value keeps alive.
    fn capacity(&self) -> Result<usize, MemoryError> {
        let (left, right) = match self {
            Self::Certificate(_) | Self::Crl => (0, 0),
            Self::SubjectName(name, _) => (name.capacity(), 0),
            Self::IssuerSerial { issuer, serial, .. } => (issuer.capacity(), serial.capacity()),
            Self::SubjectKeyIdentifier(value) => (value.capacity(), 0),
            Self::Digest { algorithm, value } => (algorithm.capacity(), value.capacity()),
        };
        left.checked_add(right).ok_or(MemoryError::CapacityOverflow)
    }
}

/// One `X509Data` entry written in this document and its element.
/// Fields drop in order: the value is freed before its charge is released.
pub(super) struct RetainedEntry {
    pub(super) element: NodeIdentity,
    pub(super) value: RetainedEntryValue,
    _reservation: MemoryReservation,
}

pub(super) struct RetainedKeyInfo<W: Work> {
    pub(super) reading: KeyInfoReading,
    pub(super) candidates: OwnedVec<RetainedCandidate, W>,
    /// The entries of every `X509Data` element of this document, in document
    /// order. Entries read from a caller-supplied resource have no element.
    pub(super) entries: OwnedVec<RetainedEntry, W>,
    /// Every `X509Data` element of this document the entries came from.
    pub(super) x509_data: OwnedVec<NodeIdentity, W>,
}

/// The lists one `KeyInfo` retention fills.
struct Retention<W: Work> {
    candidates: OwnedVec<RetainedCandidate, W>,
    entries: OwnedVec<RetainedEntry, W>,
    x509_data: OwnedVec<NodeIdentity, W>,
}

#[derive(Clone, Copy)]
pub(super) struct CapturedDigest {
    pub(super) algorithm: DigestAlgorithm,
    pub(super) computed: bool,
}

pub(super) struct ScopedCapture<'work, W: Work> {
    pub(super) seal: [u8; 1],
    pub(super) key: RefCell<CapturedKey<W>>,
    pub(super) method: Cell<Option<SelectedSignatureMethod>>,
    // Arena ordinals are private to the retained original operation, never
    // compared across parses or exposed as public provenance.
    pub(super) digests: RefCell<OwnedMap<usize, CapturedDigest, W>>,
    // Set once, for an authenticated Signature only.
    pub(super) key_info: RefCell<Option<RetainedKeyInfo<W>>>,
    pub(super) failure: Cell<Option<MemoryError>>,
    work: &'work W,
}

pub(super) struct CapturedKey<W: Work> {
    pub(super) public: Option<OwnedVec<u8, W>>,
    pub(super) binding: Option<crate::provider::ProviderBinding>,
    observations: u8,
}

impl<'work, W: Work> ScopedCapture<'work, W> {
    pub(super) fn new(work: &'work W) -> Self {
        Self {
            seal: [0],
            key: RefCell::new(CapturedKey {
                public: None,
                binding: None,
                observations: 0,
            }),
            method: Cell::new(None),
            digests: RefCell::new(work.map()),
            key_info: RefCell::new(None),
            failure: Cell::new(None),
            work,
        }
    }

    /// Move one material into accounted retention: the reservation covers the
    /// capacity the material keeps alive, so no byte is copied.
    fn retain_material(
        &self,
        candidates: &mut OwnedVec<RetainedCandidate, W>,
        origin: KeyInfoOrigin,
        material: RetainedMaterial,
    ) -> Result<(), MemoryError> {
        let reservation = self.work.memory().reserve(material.capacity()?)?;
        candidates.try_push(RetainedCandidate {
            origin,
            material,
            _reservation: reservation,
        })
    }

    /// Move one `X509Data` entry of this document into accounted retention.
    fn retain_entry(
        &self,
        entries: &mut OwnedVec<RetainedEntry, W>,
        element: NodeIdentity,
        value: RetainedEntryValue,
    ) -> Result<(), MemoryError> {
        let reservation = self.work.memory().reserve(value.capacity()?)?;
        entries.try_push(RetainedEntry {
            element,
            value,
            _reservation: reservation,
        })
    }

    /// Retain one `X509Data`: each certificate as a candidate, and, for an
    /// `X509Data` element of this document, every entry with the element the
    /// parser recorded for it. An ignored empty value is no entry.
    fn retain_x509_data(
        &self,
        view: DocumentView<'_>,
        retention: &mut Retention<W>,
        info: crate::xmldsig::parse::X509DataInfo,
        element: NodeId,
        retrieved: Option<KeyInfoOrigin>,
    ) -> Result<(), MemoryError> {
        use crate::xmldsig::parse::X509EntryKind;
        const RECORDED: &str = "the parser records one element per entry value";
        // Entries read from a caller-supplied resource have elements in that
        // resource's document, or none (a raw certificate): each certificate
        // is a candidate attributed to the instruction that read it.
        if let Some(origin) = retrieved {
            for der in info.certificates {
                self.work.charge_work(1)?;
                self.retain_material(
                    &mut retention.candidates,
                    origin,
                    RetainedMaterial::Certificate(der),
                )?;
            }
            return Ok(());
        }
        retention
            .x509_data
            .try_push(view.node_identity_by_id(element))?;
        let syntax = info.name_syntax;
        let mut certificates = info.certificates.into_iter();
        let mut subject_names = info.subject_names.into_iter();
        let mut issuer_serials = info.issuer_serials.into_iter();
        let mut skis = info.skis.into_iter();
        let mut digests = info.digests.into_iter();
        for entry in info.entry_elements.0 {
            self.work.charge_work(1)?;
            let entry_element = view.node_identity_by_id(entry.node);
            let value = match entry.kind {
                X509EntryKind::Certificate => {
                    let der = certificates.next().expect(RECORDED);
                    let index = retention.candidates.len();
                    self.retain_material(
                        &mut retention.candidates,
                        KeyInfoOrigin::Element(entry_element),
                        RetainedMaterial::Certificate(der),
                    )?;
                    RetainedEntryValue::Certificate(index)
                }
                X509EntryKind::SubjectName => {
                    RetainedEntryValue::SubjectName(subject_names.next().expect(RECORDED), syntax)
                }
                X509EntryKind::IssuerSerial => {
                    let (issuer, serial) = issuer_serials.next().expect(RECORDED);
                    RetainedEntryValue::IssuerSerial {
                        issuer,
                        serial,
                        syntax,
                    }
                }
                X509EntryKind::SubjectKeyIdentifier => {
                    RetainedEntryValue::SubjectKeyIdentifier(skis.next().expect(RECORDED))
                }
                X509EntryKind::Digest => {
                    let (algorithm, value) = digests.next().expect(RECORDED);
                    RetainedEntryValue::Digest { algorithm, value }
                }
                X509EntryKind::Crl => RetainedEntryValue::Crl,
            };
            self.retain_entry(&mut retention.entries, entry_element, value)?;
        }
        // A local X509Data is read only by the parser, which records each entry.
        debug_assert!(certificates.next().is_none(), "{RECORDED}");
        Ok(())
    }

    fn retain_source(
        &self,
        view: DocumentView<'_>,
        retention: &mut Retention<W>,
        source: KeyInfoSource,
        origin: SourceOrigin,
    ) -> Result<(), MemoryError> {
        let (element, retrieved) = match origin {
            SourceOrigin::Element(node) => (node, None),
            SourceOrigin::Retrieved(node) => (
                node,
                Some(KeyInfoOrigin::Retrieved(view.node_identity_by_id(node))),
            ),
        };
        let own = || retrieved.unwrap_or(KeyInfoOrigin::Element(view.node_identity_by_id(element)));
        let candidates = &mut retention.candidates;
        match source {
            KeyInfoSource::X509Data(info) => {
                self.retain_x509_data(view, retention, info, element, retrieved)
            }
            KeyInfoSource::KeyValue(value) => {
                self.retain_material(candidates, own(), RetainedMaterial::KeyValue(value))
            }
            KeyInfoSource::DerEncodedKeyValue(der) => self.retain_material(
                candidates,
                own(),
                RetainedMaterial::SubjectPublicKeyInfo(der),
            ),
            KeyInfoSource::RetrievalMethod {
                uri, resource_type, ..
            } => self.retain_material(
                candidates,
                own(),
                RetainedMaterial::Unmaterialized { uri, resource_type },
            ),
            // A name selects caller-held material; KeyInfo offers none itself.
            // References are expanded or refused before key selection.
            KeyInfoSource::KeyName(_) | KeyInfoSource::KeyInfoReference { .. } => Ok(()),
        }
    }

    fn retain_failure<T>(&self, result: Result<T, MemoryError>) -> Result<T, MemoryError> {
        if let Err(error) = result
            && self.failure.get().is_none()
        {
            self.failure.set(Some(error));
        }
        result
    }

    fn copy_public_evidence(&self, public: &[u8]) -> Result<OwnedVec<u8, W>, MemoryError> {
        let mut bytes = self.work.vector();
        // OwnedVec admits public.len() copy work before reserving capacity;
        // its allocator separately admits allocation work before allocation.
        // A separate byte charge here would bill the same copy twice; retain
        // its original refusal so candidate recovery cannot erase it.
        self.retain_failure(bytes.try_extend_from_slice(public))?;
        Ok(bytes)
    }
}

impl<W: Work> VerificationCapture for ScopedCapture<'_, W> {
    const RETAINS_KEY_INFO: bool = true;

    fn key_info(
        &self,
        view: DocumentView<'_>,
        reading: KeyInfoReading,
        key_info: Option<KeyInfo>,
        origins: Option<Vec<SourceOrigin>>,
        unread: Vec<(KeyInfoSource, Option<SourceOrigin>)>,
    ) -> Result<(), MemoryError> {
        self.retain_failure((|| {
            let mut retention = Retention {
                candidates: self.work.vector(),
                entries: self.work.vector(),
                x509_data: self.work.vector(),
            };
            if let (Some(key_info), Some(origins)) = (key_info, origins) {
                debug_assert_eq!(key_info.sources.len(), origins.len());
                for (source, origin) in key_info.sources.into_iter().zip(origins) {
                    self.retain_source(view, &mut retention, source, origin)?;
                }
            }
            for (source, origin) in unread {
                let origin = origin.expect("the retrieving reference attributes unread hints");
                self.retain_source(view, &mut retention, source, origin)?;
            }
            *self.key_info.borrow_mut() = Some(RetainedKeyInfo {
                reading,
                candidates: retention.candidates,
                entries: retention.entries,
                x509_data: retention.x509_data,
            });
            Ok(())
        })())
    }

    fn verify(
        &self,
        provider: &dyn crate::provider::CryptoProvider,
        key: &dyn VerifyingKey,
        input: crate::provider::SignatureVerificationInput<'_>,
    ) -> Result<bool, DsigError> {
        let result = provider.verify_with_key_receipt(key, input, &mut |event| {
            if let Some(error) = self.failure.get() {
                return Err(error.into());
            }
            if matches!(event, crate::provider::KeyVerificationEvent::BeforeCandidate { depth }
                if depth == crate::hard_limits::KEY_CANDIDATE_CEILING)
            {
                return self
                    .retain_failure(Err(MemoryError::WorkExceeded))
                    .map_err(Into::into);
            }
            self.retain_failure(self.work.charge_work(1))?;
            let crate::provider::KeyVerificationEvent::Verified(key) = event else {
                return Ok(());
            };
            let mut retained = self.key.borrow_mut();
            if retained.observations != 0 {
                // A custom composite that continues after success supplies no
                // unique winning leaf. Never pick an arbitrary success for it.
                retained.observations = 2;
                retained.public = None;
                retained.binding = None;
                return Ok(());
            }
            retained.observations = 1;
            if let Some(public) = key.association_spki(input.algorithm) {
                retained.public = Some(self.copy_public_evidence(public)?);
            }
            retained.binding = key.provider_binding().cloned();
            Ok(())
        });
        if let Some(error) = self.failure.get() {
            return Err(error.into());
        }
        result
    }
    fn method(
        &self,
        view: DocumentView<'_>,
        node: Node<'_, '_>,
        signed_info: &SignedInfo,
    ) -> Result<(), MemoryError> {
        self.retain_failure((|| {
            for child in node.children() {
                self.work.charge_work(64)?;
                if child.has_tag_name((XMLDSIG_NS, "SignatureMethod")) {
                    self.method.set(Some(SelectedSignatureMethod {
                        identity: view.node_identity(child),
                        algorithm: signed_info.signature_method,
                        has_context: !signed_info.signature_context.as_bytes().is_empty(),
                    }));
                    break;
                }
            }
            Ok(())
        })())
    }

    fn admit_digest(
        &self,
        reference: Option<NodeId>,
        algorithm: DigestAlgorithm,
    ) -> Result<(), MemoryError> {
        self.retain_failure((|| {
            if let Some(reference) = reference {
                self.digests.borrow_mut().try_insert(
                    reference.get_usize(),
                    CapturedDigest {
                        algorithm,
                        computed: false,
                    },
                )?;
            }
            Ok(())
        })())
    }

    fn computed_digest(&self, reference: Option<NodeId>) -> Result<(), MemoryError> {
        self.retain_failure((|| {
            if let Some(reference) = reference {
                let mut digests = self.digests.borrow_mut();
                let completed = digests
                    .get_mut(&reference.get_usize(), self.work)?
                    .expect("digest admitted before execution");
                completed.computed = true;
            }
            Ok(())
        })())
    }
}

pub(super) struct CapturedOperation<P, B, C> {
    pub(super) operation: OperationExecutionContext<P, B>,
    pub(super) capture: C,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use structured_asn1::memory::{Memory, MemoryAccount};

    #[test]
    fn receipt_copy_charges_exact_byte_work_before_capacity_and_stays_terminal() {
        // The bounded vector, not merely its observer event, pays every copied
        // byte exactly once. An insufficient budget must leave no retained copy.
        let public = vec![0x42; 128 * 1024];
        let exact = public.len() * 2; // One byte-copy pass plus one allocation.
        for allowance in [public.len() - 1, exact - 1, exact] {
            let work = Memory::new(Arc::new(MemoryAccount::new(public.len() * 2, allowance)));
            let capture = ScopedCapture::new(&work);
            let result = capture.copy_public_evidence(&public);
            if allowance < exact {
                assert!(matches!(result, Err(MemoryError::WorkExceeded)));
                assert_eq!(work.used(), 0);
                assert_eq!(capture.failure.get(), Some(MemoryError::WorkExceeded));
                let _ = capture.retain_failure(Err::<(), _>(MemoryError::LimitExceeded));
                assert_eq!(capture.failure.get(), Some(MemoryError::WorkExceeded));
            } else {
                let copied = match result {
                    Ok(copied) => copied,
                    Err(error) => panic!("exact admitted copy failed: {error:?}"),
                };
                assert_eq!(&*copied, public.as_slice());
                assert_eq!(work.work_used(), exact);
                drop(copied);
                assert_eq!(work.used(), 0);
            }
        }
    }

    #[test]
    fn first_receipt_resource_failure_stays_terminal() {
        // Manifest recovery must not replace an earlier allocator/capacity
        // cause with a later work error while continuing other instructions.
        let work = Memory::new(Arc::new(MemoryAccount::new(1024, 1024)));
        let capture = ScopedCapture::new(&work);
        assert!(
            capture
                .retain_failure(Err::<(), _>(MemoryError::LimitExceeded))
                .is_err()
        );
        assert!(
            capture
                .retain_failure(Err::<(), _>(MemoryError::WorkExceeded))
                .is_err()
        );
        assert_eq!(capture.failure.get(), Some(MemoryError::LimitExceeded));
    }
}
