//! Operation-bound lookups for signature-extension formats.

use super::{
    DigestAlgorithm, DsigError, MemoryError, NodeIdentity, ReferenceProcessingError,
    VerifiedSession, Work, XMLDSIG_NS,
};
#[cfg(feature = "cms")]
use crate::xmldsig::ocsp::{OcspIdentificationDigest, Purpose};
use crate::xmldsig::uri::BareNameNode;
use alloc::boxed::Box;
use alloc::sync::Arc;

/// Outcome of resolving a same-document bare-name URI (`#id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BareNameTarget {
    /// The fragment names exactly this element under the operation's ID rules.
    Element(NodeIdentity),
    /// The URI has another form: a non-empty base, no fragment, or an `XPointer`.
    NotBareName,
    /// No element, or more than one, carries this ID.
    Unresolved,
}

/// An original `DigestMethod` interpreted under the compiled digest policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestMethodResolution {
    /// A digest this crate implements and the operation policy permits.
    Supported(DigestAlgorithm),
    /// The Algorithm URI names no digest implemented by this crate.
    Unsupported,
    /// The required Algorithm attribute is absent.
    Malformed,
}

/// One incremental digest of a verified operation's provider.
pub struct SessionDigest<'p> {
    algorithm: DigestAlgorithm,
    state: Box<dyn crate::provider::DigestState + 'p>,
}

impl<'p> SessionDigest<'p> {
    /// Start `algorithm` on `provider` once `policy` permits it, admitting the
    /// state's creation and storage in `work`. The state keeps its charge.
    pub(crate) fn begin<Q: Work>(
        provider: &'p dyn crate::provider::CryptoProvider,
        policy: &crate::policy::VerificationPolicy,
        algorithm: DigestAlgorithm,
        work: &Q,
    ) -> Result<Self, DsigError> {
        policy.check_digest_algorithm(algorithm)?;
        Self::begin_permitted(provider, algorithm, work)
    }

    /// As [`Self::begin`], for an `algorithm` the caller has found permitted
    /// for its purpose.
    pub(crate) fn begin_permitted<Q: Work>(
        provider: &'p dyn crate::provider::CryptoProvider,
        algorithm: DigestAlgorithm,
        work: &Q,
    ) -> Result<Self, DsigError> {
        work.charge_work(1)?;
        let state = super::super::super::digest::begin_digest(provider, algorithm, work.memory())
            .map_err(DsigError::from)?;
        Ok(Self { algorithm, state })
    }

    /// Required digest output width, independent of provider output.
    #[must_use]
    pub fn output_len(&self) -> usize {
        self.algorithm.output_len()
    }

    /// Absorb `data`, charging its length to `work` first.
    ///
    /// # Errors
    /// Returns an error for exhausted work or failure of the selected provider's
    /// streaming update. Resource causes remain distinct from digest mismatch.
    pub fn update<Q: Work>(&mut self, data: &[u8], work: &Q) -> Result<(), DsigError> {
        work.charge_work(u64::try_from(data.len()).map_err(|_| MemoryError::WorkExceeded)?)?;
        self.state.update(data).map_err(DsigError::from)
    }

    /// Write the digest into an exactly sized caller buffer, admitting
    /// finalization work first. The output is inline, so nothing is allocated.
    ///
    /// # Errors
    /// Returns an error for the wrong output width, refused work, provider
    /// finalization failure, or an invalid provider output size.
    pub fn finish<Q: Work>(mut self, output: &mut [u8], work: &Q) -> Result<(), DsigError> {
        let width = self.algorithm.output_len();
        if output.len() != width {
            return Err(DsigError::InvalidRequest {
                reason: "digest output buffer has the wrong width",
            });
        }
        work.charge_work(width as u64)?;
        let digest = super::super::super::digest::finish_digest(self.algorithm, &mut *self.state)
            .map_err(DsigError::from)?;
        output.copy_from_slice(&digest);
        Ok(())
    }

    /// Finish into an inline output of this digest's width.
    ///
    /// # Errors
    /// Returns refused work, provider finalization failure, or an invalid
    /// provider output size.
    pub fn finish_output<Q: Work>(
        mut self,
        work: &Q,
    ) -> Result<crate::xmldsig::DigestOutput, DsigError> {
        work.charge_work(self.algorithm.output_len() as u64)?;
        super::super::super::digest::finish_digest(self.algorithm, &mut *self.state)
            .map_err(DsigError::from)
    }
}

impl<W: Work> VerifiedSession<'_, '_, '_, W> {
    /// Resolve `#id` through this operation's ID registrations, fragment
    /// unescaping and same-document ID semantics, charging `work`. `XMLDSig` 1.1
    /// §4.4.3.3 defines the bare-name form; `XPointer` and non-fragment forms are
    /// reported, never interpreted.
    /// <https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-Same-Document>
    ///
    /// # Errors
    /// Returns an error for exhausted query work, invalid URI encoding, or
    /// failure of bounded same-document lookup. Missing targets are not errors.
    pub fn resolve_bare_name_in<Q: Work>(
        &self,
        uri: &str,
        work: &Q,
    ) -> Result<BareNameTarget, DsigError> {
        work.charge_work(1)?;
        let target = self
            .resolver
            .bare_name_node_in(
                uri,
                Some(self.budgets.transforms.node_set_materialization()),
                &crate::c14n::scratch::Accounted(work),
            )
            .map_err(|error| {
                DsigError::Reference(ReferenceProcessingError::UriDereference(error))
            })?;
        Ok(match target {
            BareNameNode::NotBareName => BareNameTarget::NotBareName,
            BareNameNode::Node(node) if node.is_element() => {
                BareNameTarget::Element(self.view.node_identity(node))
            }
            BareNameNode::Node(_) | BareNameNode::Unresolved => BareNameTarget::Unresolved,
        })
    }

    /// Give `visit` the ID that a same-document `uri` names an element by: a
    /// bare name, or `#xpointer(id('name'))`, unescaped and read under this
    /// operation's ID semantics as its references were. `None` for a URI of
    /// another form. Whether an element has the ID is not looked up.
    /// <https://www.w3.org/TR/2003/REC-xptr-framework-20030325/#escaping>
    ///
    /// # Errors
    /// Returns an error for exhausted query work or storage.
    pub fn with_same_document_id_in<Q: Work, R>(
        &self,
        uri: &str,
        work: &Q,
        visit: impl FnOnce(Option<&str>) -> R,
    ) -> Result<R, DsigError> {
        work.charge_work(1)?;
        self.resolver
            .with_same_document_id_in(
                uri,
                Some(self.budgets.transforms.node_set_materialization()),
                &crate::c14n::scratch::Accounted(work),
                visit,
            )
            .map_err(|error| DsigError::Reference(ReferenceProcessingError::UriDereference(error)))
    }

    /// Interpret an original `DigestMethod` element. A recognized algorithm
    /// that the operation policy forbids is a policy error, not `Unsupported`.
    ///
    /// # Errors
    /// Returns an error for a foreign/stale identity, the wrong element type,
    /// exhausted query work, or a recognized digest denied by policy.
    pub fn resolve_digest_method_in<Q: Work>(
        &self,
        method: NodeIdentity,
        work: &Q,
    ) -> Result<DigestMethodResolution, DsigError> {
        work.charge_work(1)?;
        let node = self.view.resolve_node(method)?;
        if !node.has_tag_name((XMLDSIG_NS, "DigestMethod")) {
            return Err(DsigError::InvalidRequest {
                reason: "digest method identity is not a ds:DigestMethod",
            });
        }
        let mut algorithm = None;
        for attribute in node.attributes() {
            work.charge_work(
                u64::try_from(attribute.name().len() + 1).map_err(|_| MemoryError::WorkExceeded)?,
            )?;
            if attribute.namespace().is_none() && attribute.name() == "Algorithm" {
                algorithm = Some(attribute.value());
                break;
            }
        }
        let Some(uri) = algorithm else {
            return Ok(DigestMethodResolution::Malformed);
        };
        work.charge_work(u64::try_from(uri.len()).map_err(|_| MemoryError::WorkExceeded)?)?;
        // XMLDSig 1.1 §4.4.3.5 types Algorithm as anyURI, whose whiteSpace is
        // collapse (XSD 1.0 §4.3.6). No algorithm URI has interior whitespace,
        // so trimming the four XML whitespace characters decides the same.
        // https://www.w3.org/TR/2004/REC-xmlschema-2-20041028/#rf-whiteSpace
        self.resolve_digest_uri_in(uri.trim_matches([' ', '\t', '\r', '\n']), work)
    }

    /// Interpret exactly `uri` as a digest `Algorithm` under the compiled
    /// digest policy, as for a new `DigestMethod` this operation writes. The
    /// value is not normalized.
    ///
    /// # Errors
    /// Returns an error for exhausted query work or a recognized digest denied
    /// by policy.
    pub fn resolve_digest_uri_in<Q: Work>(
        &self,
        uri: &str,
        work: &Q,
    ) -> Result<DigestMethodResolution, DsigError> {
        work.charge_work(u64::try_from(uri.len()).map_err(|_| MemoryError::WorkExceeded)?)?;
        let Some(algorithm) = DigestAlgorithm::from_uri(uri) else {
            return Ok(DigestMethodResolution::Unsupported);
        };
        self.context.policy.check_digest_algorithm(algorithm)?;
        Ok(DigestMethodResolution::Supported(algorithm))
    }

    /// Start an incremental digest with the selected provider under the
    /// compiled digest policy, its state charged to `work` for its whole life.
    ///
    /// # Errors
    /// Returns an error for a digest denied by policy, an unavailable provider
    /// capability, a resource refusal, or failure to create the provider's
    /// incremental state.
    pub fn begin_digest<Q: Work>(
        &self,
        algorithm: DigestAlgorithm,
        work: &Q,
    ) -> Result<SessionDigest<'_>, DsigError> {
        SessionDigest::begin(self.context.provider, &self.context.policy, algorithm, work)
    }

    /// CMS and RFC 3161 signature checks through this operation's provider,
    /// digest and certificate-signature policy and RSA/DSA key policy. Each
    /// call opens a new certificate account, as [`Self::certificate_parser`]
    /// does, so one CMS processing session uses one provider.
    #[cfg(feature = "cms")]
    pub fn cms_provider(&self) -> crate::xmldsig::cms::CmsProvider<'_> {
        crate::xmldsig::cms::CmsProvider::new(self.context.provider, &self.context.policy)
    }

    /// The issuer hashes of a `CertID` in an OCSP response, through this
    /// operation's provider and under
    /// [`KeyTrustPolicy::ocsp_cert_id_digests`](crate::policy::KeyTrustPolicy::ocsp_cert_id_digests).
    #[cfg(feature = "cms")]
    pub fn ocsp_cert_id_digest(&self) -> OcspIdentificationDigest<'_> {
        self.ocsp_digest(Purpose::CertId)
    }

    /// The key hash that names an OCSP responder, through this operation's
    /// provider and under
    /// [`KeyTrustPolicy::ocsp_responder_by_key`](crate::policy::KeyTrustPolicy::ocsp_responder_by_key).
    #[cfg(feature = "cms")]
    pub fn ocsp_responder_key_digest(&self) -> OcspIdentificationDigest<'_> {
        self.ocsp_digest(Purpose::ResponderKey)
    }

    /// Both of the above, for a check that takes one digest. A request for
    /// SHA-1 does not say which of them it is for, so it needs both
    /// permissions.
    #[cfg(feature = "cms")]
    pub fn ocsp_identification_digest(&self) -> OcspIdentificationDigest<'_> {
        self.ocsp_digest(Purpose::Either)
    }

    #[cfg(feature = "cms")]
    fn ocsp_digest(&self, purpose: Purpose) -> OcspIdentificationDigest<'_> {
        let context = &self.context;
        OcspIdentificationDigest::new(context.provider, &context.policy.key_trust, purpose)
    }

    /// This verified request's own execution. A continuation that funds its
    /// work from the request, rather than from a separately supplied query
    /// account, keeps the caller's local and aggregate ceilings.
    pub fn execution(&self) -> &W {
        self.work
    }

    /// A DER certificate parser bounded by this operation's X.509 resource
    /// policy (`max_x509_work`, `max_x509_workspace_bytes`, under the hard
    /// ceilings), on a fresh account of its own, as verification's
    /// certificate processing is. Path validation and certificate storage
    /// that use its account obey the same limits.
    pub fn certificate_parser(&self) -> structured_asn1::Parser {
        super::super::super::pkix::CertificateSession::new(&self.context.policy.resources)
            .into_parser()
    }

    /// Shared path-processor bounds from this operation's key-trust policy,
    /// the same bounds verification applied to its own paths.
    pub fn certificate_path_bounds(&self) -> structured_pkix::path::ValidationBounds {
        super::super::super::pkix::path_bounds(self.context.policy.key_trust.max_x509_chain_depth)
    }

    /// The bounds of a search for the paths to a certificate: those of
    /// [`Self::certificate_path_bounds`], and as many paths as the key-trust
    /// policy admits (`max_x509_candidate_paths`).
    pub fn certificate_path_search_bounds(&self) -> structured_pkix::path::Bounds {
        let path = self.certificate_path_bounds();
        structured_pkix::path::Bounds {
            depth: path.depth,
            work: path.work,
            policies: path.policies,
            paths: self.context.policy.key_trust.max_x509_candidate_paths,
            ..structured_pkix::path::Bounds::default()
        }
    }

    /// How this operation's key-trust policy took a signer that is itself a
    /// trust anchor (EN 319 102-1 V1.4.1 §5.2.6.4 step 1).
    pub fn trust_anchor_signer(&self) -> crate::policy::TrustAnchorSigner {
        self.context.policy.key_trust.trust_anchor_signer
    }

    /// The shared path processor's validity rules under this operation's
    /// key-trust policy (EN 319 102-1 V1.4.1 §5.2.6.4 step 4), the rules
    /// verification applied to its own paths.
    pub fn certificate_path_validity(&self) -> structured_pkix::path::ValidityPolicy {
        super::super::super::pkix::path_validity(self.context.policy.key_trust.validity_model)
    }

    /// Whether this operation runs under the very snapshot `policy`, given to
    /// [`VerifyContext::shared_policy`](crate::xmldsig::VerifyContext::shared_policy).
    /// An equal policy is another one. A snapshot without a validation time is
    /// still that snapshot where the operation took the time from the host's
    /// clock.
    pub fn is_under(&self, policy: &Arc<crate::policy::VerificationPolicy>) -> bool {
        let supplied = self.context.policy_without_time.as_ref();
        Arc::ptr_eq(supplied.unwrap_or(&self.context.policy), policy)
    }

    /// The `XAdES` syntaxes this operation's policy reads.
    pub fn xades_syntax(&self) -> crate::policy::XadesSyntax {
        self.context.policy.xades_syntax
    }

    /// How this operation's compiled policy reads timestamp tokens.
    pub fn timestamp_token_encoding(&self) -> crate::policy::TimestampTokenEncoding {
        self.context.policy.timestamp_token_encoding
    }

    /// CRL and OCSP signature checks through this operation's provider,
    /// certificate-signature permissions and RSA/DSA key policy. Any key that
    /// passes them is otherwise checked as supplied: the caller establishes
    /// that key's authority.
    pub fn revocation_verifier(&self) -> super::super::super::pkix::RevocationVerifier<'_> {
        super::super::super::pkix::RevocationVerifier::new(
            self.context.provider,
            &self.context.policy.key_trust,
            super::super::super::pkix::CertificateSession::new(&self.context.policy.resources),
        )
    }

    /// Certificate-path signature checks for `chain` and `anchor` through this
    /// operation's provider and certificate trust policy. Issuer key material
    /// is read on a fresh account bounded by this operation's X.509 resource
    /// policy, as [`Self::certificate_parser`] is.
    pub fn certificate_path_verifier<'a, 'p>(
        &'p self,
        chain: &'p [&'a structured_pkix::Certificate<'a>],
        anchor: &'a structured_pkix::Certificate<'a>,
    ) -> super::super::super::pkix::CertificatePathVerifier<'a, 'p> {
        super::super::super::pkix::CertificatePathVerifier::new(
            self.context.provider,
            &self.context.policy.key_trust,
            chain,
            anchor,
            super::super::super::pkix::CertificateSession::new(&self.context.policy.resources),
        )
    }
}

#[cfg(test)]
mod digest_admission_tests {
    use super::*;
    use std::cell::Cell;

    struct Observed<'a>(&'a Cell<bool>);
    impl crate::provider::DigestState for Observed<'_> {
        fn update(&mut self, _: &[u8]) -> Result<(), crate::provider::ProviderError> {
            Ok(())
        }
        fn finalize(
            &mut self,
            _: &mut [u8; crate::xmldsig::MAX_DIGEST_OUTPUT],
        ) -> Result<usize, crate::provider::ProviderError> {
            self.0.set(true);
            Ok(32)
        }
    }

    #[test]
    fn digest_refusals_never_enter_provider_finalize() {
        // Wrong output shape and spent work fail before the backend. The output
        // is inline, so no storage is needed and an empty account suffices.
        for (work, width) in [(31, 32), (100, 31), (100, 32)] {
            let memory = structured_asn1::memory::Memory::new(std::sync::Arc::new(
                structured_asn1::memory::MemoryAccount::new(0, work),
            ));
            let called = Cell::new(false);
            let state = SessionDigest {
                algorithm: DigestAlgorithm::Sha256,
                state: Box::new(Observed(&called)),
            };
            let mut output = [0; 32];
            let result = state.finish(&mut output[..width], &memory);
            let admitted = work == 100 && width == 32;
            assert_eq!(result.is_ok(), admitted, "{result:?}");
            assert_eq!(called.get(), admitted);
            assert_eq!(memory.used(), 0);
        }
    }

    fn account(capacity: usize, work: usize) -> structured_asn1::memory::Memory {
        structured_asn1::memory::Memory::new(std::sync::Arc::new(
            structured_asn1::memory::MemoryAccount::new(capacity, work),
        ))
    }

    fn begin(
        memory: &structured_asn1::memory::Memory,
    ) -> Result<SessionDigest<'static>, DsigError> {
        SessionDigest::begin(
            crate::provider::default_provider(),
            &crate::policy::VerificationPolicy::default(),
            DigestAlgorithm::Sha256,
            memory,
        )
    }

    #[test]
    fn a_state_that_does_not_fit_is_refused_before_it_exists() {
        // A resource cause, not an unsupported capability or a mismatch.
        for (capacity, work, expected) in [
            (0, 100, MemoryError::LimitExceeded),
            (1 << 20, 0, MemoryError::WorkExceeded),
        ] {
            let memory = account(capacity, work);
            let failure = begin(&memory).err().expect("the account refuses");
            let resource = match failure {
                DsigError::Provider(crate::provider::ProviderError::Resource(cause))
                | DsigError::SharedExecution(cause) => cause,
                other => panic!("{other:?}"),
            };
            assert_eq!(resource, expected);
            assert_eq!(memory.used(), 0);
        }
    }

    #[test]
    fn a_state_keeps_its_charge_until_it_is_gone() {
        // On success and on drop alike, and its whole block, not its output width.
        let memory = account(1 << 20, 1 << 20);
        let state = begin(&memory).expect("admitted");
        let held = memory.used();
        assert!(held > 32, "{held}");
        let mut output = [0; 32];
        state.finish(&mut output, &memory).expect("finished");
        assert_eq!(memory.used(), 0);
        drop(begin(&memory).expect("admitted"));
        assert_eq!(memory.used(), 0);
    }

    #[test]
    fn exactly_the_state_size_is_enough() {
        let measured = account(1 << 20, 1 << 20);
        let state = begin(&measured).expect("admitted");
        let exact = measured.used();
        drop(state);
        begin(&account(exact, 100)).expect("the block fits exactly");
        assert!(begin(&account(exact - 1, 100)).is_err());
    }

    #[test]
    fn chunk_boundaries_do_not_change_the_digest() {
        let memory = account(1 << 20, 1 << 20);
        let message = b"the same bytes in any number of updates";
        let mut whole = begin(&memory).expect("admitted");
        whole.update(message, &memory).expect("absorbed");
        let whole = whole.finish_output(&memory).expect("finished");
        for split in 0..=message.len() {
            let mut parts = begin(&memory).expect("admitted");
            let (left, right) = message.split_at(split);
            parts.update(left, &memory).expect("absorbed");
            parts.update(right, &memory).expect("absorbed");
            let parts = parts.finish_output(&memory).expect("finished");
            assert_eq!(&*parts, &*whole);
        }
        let one_shot = crate::xmldsig::compute_digest_with_provider(
            crate::provider::default_provider(),
            DigestAlgorithm::Sha256,
            message,
            &memory,
        )
        .expect("digested");
        assert_eq!(&*one_shot, &*whole);
    }

    #[test]
    fn the_one_shot_refuses_like_the_stream() {
        let memory = account(0, 100);
        assert_eq!(
            crate::xmldsig::compute_digest_with_provider(
                crate::provider::default_provider(),
                DigestAlgorithm::Sha256,
                b"",
                &memory,
            )
            .err(),
            Some(crate::provider::ProviderError::Resource(
                MemoryError::LimitExceeded
            ))
        );
    }
}
