//! One original `KeyInfo` entry compared with a caller-given certificate.

use super::super::super::capture::{RetainedEntryValue, RetainedMaterial};
use super::super::{DsigError, NodeIdentity, VerifiedSession, Work};
use super::KeyInfoOrigin;
use crate::provider::KeyAssociation;
use crate::xmldsig::DigestAlgorithm;
use crate::xmldsig::parse::{
    ParseError, selector_serial, source_digest_matches, source_serial_matches,
};
use crate::xmldsig::pkix::CertificateSession;
use structured_pkix::Certificate;
use structured_pkix::path::EffectiveKey;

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
    /// an SKI the certificate does not carry or a key the provider cannot
    /// relate. This is never a mismatch.
    Unchecked,
    /// The entry names no certificate or key: an `X509CRL`, an extension
    /// element or an empty value the policy ignored inside `X509Data`, or a
    /// `RetrievalMethod` whose resource verification did not read.
    Unrelated,
}

/// A located X.509 processing failure keeps its resource cause; any other
/// failure means the written value cannot be compared.
fn settled(result: Result<bool, ParseError>) -> Result<KeyInfoEntryComparison, DsigError> {
    match result {
        Ok(true) => Ok(KeyInfoEntryComparison::Matches),
        Ok(false) => Ok(KeyInfoEntryComparison::Mismatch),
        Err(ParseError::Certificate(error)) if error.is_resource() => {
            Err(ParseError::Certificate(error).into())
        }
        Err(_) => Ok(KeyInfoEntryComparison::Unchecked),
    }
}

/// Read the caller's certificate within the operation's X.509 limits, its
/// length first charged to the query.
fn read_certificate<'s, Q: Work>(
    session: &'s CertificateSession,
    certificate: &'s [u8],
    work: &Q,
) -> Result<Certificate<'s>, DsigError> {
    work.charge_work(certificate.len() as u64)?;
    session
        .read(certificate)
        .map_err(|error| ParseError::from(error).into())
}

impl<W: Work> VerifiedSession<'_, '_, '_, W> {
    /// Compare one original entry of an authenticated Signature's `KeyInfo`
    /// with `certificate`, a DER X.509 certificate, as verification read the
    /// entry: no second parse of the document and no lookup.
    ///
    /// `entry` is a child of one of the `KeyInfo`'s `X509Data` elements, or
    /// its `KeyValue` or `dsig11:DEREncodedKeyValue` element. `X509Certificate`
    /// matches the identical certificate; `X509SKI` its subject key identifier
    /// extension; `X509SubjectName` and `X509IssuerSerial` its subject, or its
    /// issuer and serial number, as `XMLDSig` 1.1 section 4.5.4 defines them,
    /// in the operation's name syntax; `dsig11:X509Digest` the digest of its
    /// encoding; a key value its public key, compared by the operation's
    /// provider so that two encodings of one key match. Selecting the signature,
    /// finding the entry and every comparison charge `work`; the certificate is
    /// read within the operation's X.509 resource limits.
    ///
    /// # Errors
    /// Returns a processing error for a foreign or unauthenticated signature,
    /// a node that is not an entry of its `KeyInfo`, a certificate that is not
    /// DER X.509, or exhausted query work or X.509 resources.
    pub fn compare_key_info_entry_in<Q: Work>(
        &self,
        signature: NodeIdentity,
        entry: NodeIdentity,
        certificate: &[u8],
        work: &Q,
    ) -> Result<KeyInfoEntryComparison, DsigError> {
        let index = self.authenticated_signature_in(signature, work)?;
        let retained = self.operations[index].capture.key_info.borrow();
        let Some(retained) = retained.as_ref() else {
            return Err(DsigError::InvalidRequest {
                reason: "selected Signature has no retained KeyInfo",
            });
        };
        for written in &retained.entries {
            work.charge_work(1)?;
            if written.element == entry {
                return self.compare_entry_value(
                    &written.value,
                    &retained.candidates,
                    certificate,
                    work,
                );
            }
        }
        for candidate in &retained.candidates {
            work.charge_work(1)?;
            if candidate.origin != KeyInfoOrigin::Element(entry) {
                continue;
            }
            return match &candidate.material {
                RetainedMaterial::KeyValue(value) => match value.to_spki_der() {
                    Ok(spki) => self.compare_key(&spki, certificate, work),
                    // A value without its domain parameters or of an
                    // unsupported family has no key to compare.
                    Err(_) => Ok(KeyInfoEntryComparison::Unchecked),
                },
                RetainedMaterial::SubjectPublicKeyInfo(spki) => {
                    self.compare_key(spki, certificate, work)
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
        Err(DsigError::InvalidRequest {
            reason: "node is not an entry of the selected Signature's KeyInfo",
        })
    }

    fn compare_entry_value<Q: Work>(
        &self,
        value: &RetainedEntryValue,
        candidates: &[super::super::super::capture::RetainedCandidate],
        certificate: &[u8],
        work: &Q,
    ) -> Result<KeyInfoEntryComparison, DsigError> {
        // Only a comparison that reads the certificate opens a session for it.
        let session = || CertificateSession::new(&self.context.policy.resources);
        match value {
            RetainedEntryValue::Certificate(index) => {
                let RetainedMaterial::Certificate(der) = &candidates[*index].material else {
                    unreachable!("a certificate entry indexes its certificate candidate");
                };
                work.charge_work(der.len().min(certificate.len()) as u64)?;
                Ok(if der.as_slice() == certificate {
                    KeyInfoEntryComparison::Matches
                } else {
                    KeyInfoEntryComparison::Mismatch
                })
            }
            RetainedEntryValue::SubjectName(name, syntax) => {
                let session = session();
                let decoded = read_certificate(&session, certificate, work)?;
                settled((|| {
                    let selector = session.selector(name, *syntax)?;
                    selector
                        .matches_name(decoded.tbs().subject(), session.memory())
                        .map_err(|error| session.parse_failure(error))
                })())
            }
            RetainedEntryValue::IssuerSerial {
                issuer,
                serial,
                syntax,
            } => {
                let session = session();
                let decoded = read_certificate(&session, certificate, work)?;
                settled((|| {
                    let serial = selector_serial(serial, &session)?;
                    let selector = session.selector(issuer, *syntax)?;
                    Ok(source_serial_matches(&serial, &decoded, &session)?
                        && selector
                            .matches_name(decoded.tbs().issuer(), session.memory())
                            .map_err(|error| session.parse_failure(error))?)
                })())
            }
            RetainedEntryValue::SubjectKeyIdentifier(expected) => {
                let session = session();
                let decoded = read_certificate(&session, certificate, work)?;
                let identifier = decoded
                    .tbs()
                    .extensions()
                    .subject_key_identifier(session.memory())
                    .map_err(|error| session.parse_failure(error));
                match identifier {
                    // XMLDSig 1.1 section 4.5.4: X509SKI is the value of the
                    // certificate's subject key identifier extension, which a
                    // certificate without that extension cannot be compared with.
                    Ok(None) => Ok(KeyInfoEntryComparison::Unchecked),
                    Ok(Some(identifier)) => {
                        work.charge_work(expected.len() as u64)?;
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
                work.charge_work(certificate.len() as u64)?;
                settled(source_digest_matches(
                    self.context.provider,
                    algorithm,
                    certificate,
                    value,
                    &session(),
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
        certificate: &[u8],
        work: &Q,
    ) -> Result<KeyInfoEntryComparison, DsigError> {
        let session = CertificateSession::new(&self.context.policy.resources);
        let decoded = read_certificate(&session, certificate, work)?;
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
