//! One original `KeyInfo` entry compared with a caller-given certificate.

use super::super::super::capture::{RetainedEntryValue, RetainedMaterial};
use super::super::{DsigError, NodeIdentity, VerifiedSession, Work};
use super::{KeyInfoOrigin, KeyInfoReading};
use crate::policy::PolicyViolation;
use crate::provider::{KeyAssociation, ProviderError, query_refusal};
use crate::xmldsig::DigestAlgorithm;
use crate::xmldsig::parse::{
    ParseError, XMLDSIG_NS, selector_serial, source_digest_matches_in, source_serial_matches,
};
use crate::xmldsig::pkix::CertificateSession;
use structured_asn1::memory::MemoryError;
use structured_pkix::Certificate;
use structured_pkix::path::EffectiveKey;

#[cfg(test)]
mod tests;

/// DER framing a `SubjectPublicKeyInfo` adds around its key components
/// (RFC 5280 4.1.2.7): the outer, algorithm and key SEQUENCEs, the algorithm
/// OBJECT IDENTIFIER and parameters, the BIT STRING and up to four INTEGER
/// headers, each length in at most four octets (X.690 8.1.3.5).
const SPKI_FRAMING_BYTES: usize = 96;

/// Storage converting a key value into a DER key keeps alive at its peak:
/// two encodings of the components. Each encoder keeps its inner encoding
/// (PKCS#1, or the DSA or DH parameters and key INTEGER) alive while it
/// writes the `SubjectPublicKeyInfo` around it, and the arithmetic encoders
/// copy their DER document out. Scratch storage inside a cryptographic
/// backend's own arithmetic is that backend's to admit.
fn conversion_storage(material: &RetainedMaterial) -> Result<usize, MemoryError> {
    material
        .capacity()?
        .checked_add(SPKI_FRAMING_BYTES)
        .and_then(|encoding| encoding.checked_mul(2))
        .ok_or(MemoryError::CapacityOverflow)
}

/// What one written `KeyInfo` entry says about a certificate. Each answer
/// comes from the value as verification read it; none is a trust decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyInfoEntryComparison {
    /// The written value names this certificate or its public key.
    Matches,
    /// The written value was read and names another certificate or key.
    Mismatch,
    /// The value cannot be compared with this certificate: a selector its
    /// syntax does not read, a digest method the provider does not support,
    /// an SKI the certificate does not carry, a key the provider cannot
    /// relate, or any entry of a `KeyInfo` verification did not read because
    /// the key came from elsewhere. This is never a mismatch.
    Unchecked,
    /// The entry names no certificate or key: an `X509CRL`, an extension
    /// element or an empty value the policy ignored inside `X509Data`, or a
    /// `RetrievalMethod` whose resource verification did not read.
    Unrelated,
}

/// A spent allowance keeps its resource cause; any other failure means the
/// written value cannot be compared.
fn settled(result: Result<bool, ParseError>) -> Result<KeyInfoEntryComparison, DsigError> {
    match result {
        Ok(true) => Ok(KeyInfoEntryComparison::Matches),
        Ok(false) => Ok(KeyInfoEntryComparison::Mismatch),
        // The query, or one read's X.509 work ceiling, refused the step.
        Err(ParseError::Certificate(error)) if error.is_resource() => {
            Err(query_refusal(&error).into())
        }
        Err(
            error @ (ParseError::Policy(PolicyViolation::ResourceLimitExceeded { .. })
            | ParseError::Provider(ProviderError::Resource(_))),
        ) => Err(error.into()),
        Err(_) => Ok(KeyInfoEntryComparison::Unchecked),
    }
}

fn not_an_entry() -> DsigError {
    DsigError::InvalidRequest {
        reason: "node is not an entry of the selected Signature's KeyInfo",
    }
}

impl<W: Work> VerifiedSession<'_, '_, '_, W> {
    /// Compare one original entry of an authenticated Signature's `KeyInfo`
    /// with `certificate`, an X.509 certificate the caller already read, as
    /// verification read the entry: no second parse of the document or of
    /// the certificate, and no lookup.
    ///
    /// `entry` is a child of one of the `KeyInfo`'s `X509Data` elements, or
    /// its `KeyValue` or `dsig11:DEREncodedKeyValue` element. `X509Certificate`
    /// matches the identical certificate; `X509SKI` its subject key identifier
    /// extension; `X509SubjectName` and `X509IssuerSerial` its subject, or its
    /// issuer and serial number, as `XMLDSig` 1.1 section 4.5.4 defines them,
    /// in the operation's name syntax; `dsig11:X509Digest` the digest of its
    /// encoding; a key value its public key, compared by the operation's
    /// provider so that two encodings of one key match. When verification did
    /// not read the `KeyInfo`, every node inside it is
    /// [`KeyInfoEntryComparison::Unchecked`].
    ///
    /// `work` pays for everything: selecting the signature, finding the entry,
    /// reading names, converting a key value and every comparison, each
    /// admitted before it runs. A written name is read within the operation's
    /// X.509 work ceiling; whatever reads or compares the certificate's data
    /// also stays within the work ceiling of the parser that read it.
    ///
    /// # Errors
    /// Returns a processing error for a foreign or unauthenticated signature,
    /// a node that is not an entry of its `KeyInfo`, or exhausted query work,
    /// certificate parser work or storage.
    pub fn compare_key_info_entry_in<Q: Work>(
        &self,
        signature: NodeIdentity,
        entry: NodeIdentity,
        certificate: &Certificate<'_>,
        work: &Q,
    ) -> Result<KeyInfoEntryComparison, DsigError> {
        let index = self.authenticated_signature_in(signature, work)?;
        let retained = self.operations[index].capture.key_info.borrow();
        let Some(retained) = retained.as_ref() else {
            return Err(DsigError::InvalidRequest {
                reason: "selected Signature has no retained KeyInfo",
            });
        };
        if retained.reading != KeyInfoReading::Read {
            // A key from the caller or a resolver leaves KeyInfo unread, so
            // none of its entries holds a value to compare.
            return if self.within_key_info(signature, entry, work)? {
                Ok(KeyInfoEntryComparison::Unchecked)
            } else {
                Err(not_an_entry())
            };
        }
        // Work on the certificate's data is funded by the query and bounded
        // by the ceiling of the parser that read the certificate.
        let compared = certificate.execution_in(work);
        for written in &retained.entries {
            work.charge_work(1)?;
            if written.element == entry {
                let session =
                    CertificateSession::for_query(&self.context.policy.resources, work.memory());
                return self.compare_entry_value(
                    &written.value,
                    &retained.candidates,
                    &session,
                    certificate,
                    work,
                    &compared,
                );
            }
        }
        for candidate in &retained.candidates {
            work.charge_work(1)?;
            if candidate.origin != KeyInfoOrigin::Element(entry) {
                continue;
            }
            return match &candidate.material {
                RetainedMaterial::KeyValue(value) => {
                    // Conversion validates the components and allocates the
                    // DER key: both are admitted before any of it runs.
                    let components = candidate.material.capacity()?;
                    work.charge_work(components as u64)?;
                    let _key_storage = work
                        .memory()
                        .reserve(conversion_storage(&candidate.material)?)?;
                    match value.to_spki_der() {
                        Ok(spki) => self.compare_key(&spki, certificate, &compared),
                        // A value without its domain parameters or of an
                        // unsupported family has no key to compare.
                        Err(_) => Ok(KeyInfoEntryComparison::Unchecked),
                    }
                }
                RetainedMaterial::SubjectPublicKeyInfo(spki) => {
                    self.compare_key(spki, certificate, &compared)
                }
                // A certificate element is an entry, found above; a
                // RetrievalMethod verification did not read offers nothing.
                RetainedMaterial::Certificate(_) | RetainedMaterial::Unmaterialized { .. } => {
                    Ok(KeyInfoEntryComparison::Unrelated)
                }
            };
        }
        // Another child of an X509Data element of this KeyInfo is no entry.
        work.charge_work(1)?;
        let parent = self
            .view
            .resolve_node(entry)?
            .parent()
            .map(|parent| self.view.node_identity(parent));
        for data in &retained.x509_data {
            work.charge_work(1)?;
            if Some(*data) == parent {
                return Ok(KeyInfoEntryComparison::Unrelated);
            }
        }
        Err(not_an_entry())
    }

    /// Whether `node` lies inside the `ds:KeyInfo` child of `signature`.
    fn within_key_info<Q: Work>(
        &self,
        signature: NodeIdentity,
        node: NodeIdentity,
        work: &Q,
    ) -> Result<bool, DsigError> {
        let mut current = self.view.resolve_node(node)?;
        while let Some(parent) = current.parent() {
            work.charge_work(1)?;
            if self.view.node_identity(parent) == signature {
                return Ok(self.view.node_identity(current) != node
                    && current.has_tag_name((XMLDSIG_NS, "KeyInfo")));
            }
            current = parent;
        }
        Ok(false)
    }

    /// `query` reads the written value alone; `compared` funds every step
    /// that reads or compares the certificate's data.
    fn compare_entry_value<Q: Work, C: Work>(
        &self,
        value: &RetainedEntryValue,
        candidates: &[super::super::super::capture::RetainedCandidate],
        session: &CertificateSession,
        decoded: &Certificate<'_>,
        query: &Q,
        compared: &C,
    ) -> Result<KeyInfoEntryComparison, DsigError> {
        // The comparison is admitted under the certificate's ceiling before
        // it runs: a name or serial of another shape answers without charging
        // anything itself, and a spent parser must refuse, not answer.
        if !matches!(value, RetainedEntryValue::Crl) {
            compared.charge_work(1)?;
        }
        match value {
            RetainedEntryValue::Certificate(index) => {
                let RetainedMaterial::Certificate(der) = &candidates[*index].material else {
                    unreachable!("a certificate entry indexes its certificate candidate");
                };
                let certificate = decoded.as_bytes();
                compared.charge_work(der.len().min(certificate.len()) as u64)?;
                Ok(if der.as_slice() == certificate {
                    KeyInfoEntryComparison::Matches
                } else {
                    KeyInfoEntryComparison::Mismatch
                })
            }
            RetainedEntryValue::SubjectName(name, syntax) => settled((|| {
                let selector = session.selector_in(name, *syntax, query)?;
                selector
                    .matches_name(decoded.tbs().subject(), compared)
                    .map_err(|error| session.parse_failure(error))
            })()),
            RetainedEntryValue::IssuerSerial {
                issuer,
                serial,
                syntax,
            } => settled((|| {
                let serial = selector_serial(serial, session, query)?;
                let selector = session.selector_in(issuer, *syntax, query)?;
                Ok(source_serial_matches(&serial, decoded, session, compared)?
                    && selector
                        .matches_name(decoded.tbs().issuer(), compared)
                        .map_err(|error| session.parse_failure(error))?)
            })()),
            RetainedEntryValue::SubjectKeyIdentifier(expected) => {
                let identifier = decoded
                    .tbs()
                    .extensions()
                    .subject_key_identifier(compared)
                    .map_err(|error| session.parse_failure(error));
                match identifier {
                    // XMLDSig 1.1 section 4.5.4: X509SKI is the value of the
                    // certificate's subject key identifier extension, which a
                    // certificate without that extension cannot be compared with.
                    Ok(None) => Ok(KeyInfoEntryComparison::Unchecked),
                    Ok(Some(identifier)) => {
                        compared.charge_work(expected.len() as u64)?;
                        Ok(if identifier.as_bytes() == expected.as_slice() {
                            KeyInfoEntryComparison::Matches
                        } else {
                            KeyInfoEntryComparison::Mismatch
                        })
                    }
                    Err(error) => settled(Err(error)),
                }
            }
            RetainedEntryValue::Digest { algorithm, value } => {
                let Some(algorithm) = DigestAlgorithm::from_uri(algorithm) else {
                    return Ok(KeyInfoEntryComparison::Unchecked);
                };
                settled(source_digest_matches_in(
                    self.context.provider,
                    algorithm,
                    decoded.as_bytes(),
                    value,
                    session,
                    compared,
                ))
            }
            RetainedEntryValue::Crl => Ok(KeyInfoEntryComparison::Unrelated),
        }
    }

    /// Relate a written public key with the certificate's through the
    /// operation's provider: encodings of one key may differ.
    fn compare_key<Q: Work>(
        &self,
        spki: &[u8],
        decoded: &Certificate<'_>,
        work: &Q,
    ) -> Result<KeyInfoEntryComparison, DsigError> {
        let expected = EffectiveKey::standing(decoded.tbs().public_key());
        let association = crate::provider::with_actual_key(spki, work, |actual, query, charge| {
            self.context
                .provider
                .associate_verification_key(actual, expected, query, charge)
        })?;
        Ok(match association {
            KeyAssociation::Same => KeyInfoEntryComparison::Matches,
            KeyAssociation::Mismatch => KeyInfoEntryComparison::Mismatch,
            KeyAssociation::Unproven => KeyInfoEntryComparison::Unchecked,
        })
    }
}
