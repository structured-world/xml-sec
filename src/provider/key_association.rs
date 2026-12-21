//! Selected-provider evidence, separate from key authorization and trust.

use crate::xmldsig::{DsigError, SignatureAlgorithm, SignatureContext, VerifyingKey};
use structured_asn1::memory::{Execution, MemoryError, Work};
use structured_pkix::PublicKeyInfo;
#[cfg(feature = "rustcrypto")]
use structured_pkix::path::EffectiveKey;

/// Public-key association established by the originally selected provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAssociation {
    /// The expected effective public key is the successful verification key.
    Same,
    /// Public-key semantics establish a different key.
    Mismatch,
    /// Available public evidence cannot establish either conclusion.
    Unproven,
}

/// Borrowed input to one original signature verification, never a second pass.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct SignatureVerificationInput<'a> {
    /// Originally parsed method and effective parameters.
    pub algorithm: SignatureAlgorithm,
    /// Originally parsed domain separation.
    pub context: &'a SignatureContext,
    /// Original canonical `SignedInfo` bytes.
    pub data: &'a [u8],
    /// Original decoded `SignatureValue`.
    pub signature: &'a [u8],
    /// The verification operation's key-material account, when the input
    /// comes from one; a standalone provider call reads under its own. Only
    /// the native provider reads SPKI itself; the software provider reads it
    /// through the operation-scoped key hooks.
    #[cfg(feature = "aws-lc-fips")]
    certificates: Option<&'a crate::xmldsig::pkix::CertificateSession>,
}

impl<'a> SignatureVerificationInput<'a> {
    /// Input for a standalone verification outside a [`VerifyContext`] operation.
    ///
    /// [`VerifyContext`]: crate::xmldsig::VerifyContext
    #[must_use]
    pub fn new(
        algorithm: SignatureAlgorithm,
        context: &'a SignatureContext,
        data: &'a [u8],
        signature: &'a [u8],
    ) -> Self {
        Self {
            algorithm,
            context,
            data,
            signature,
            #[cfg(feature = "aws-lc-fips")]
            certificates: None,
        }
    }

    #[cfg(feature = "aws-lc-fips")]
    pub(crate) fn with_certificates(
        self,
        certificates: &'a crate::xmldsig::pkix::CertificateSession,
    ) -> Self {
        Self {
            certificates: Some(certificates),
            ..self
        }
    }

    /// Reads `use_session` under the operation's account, or a standalone
    /// hard-ceiling account when this input belongs to no operation.
    #[cfg(feature = "aws-lc-fips")]
    pub(crate) fn with_session<T>(
        &self,
        use_session: impl FnOnce(&crate::xmldsig::pkix::CertificateSession) -> T,
    ) -> T {
        match self.certificates {
            Some(session) => use_session(session),
            None => use_session(&crate::xmldsig::pkix::CertificateSession::standalone()),
        }
    }
}

/// Provider observations; only a successful leaf can supply key evidence.
pub enum KeyVerificationEvent<'a> {
    /// Admit another candidate dispatch; a previous terminal refusal stays terminal.
    BeforeCandidate {
        /// Nested composite depth, bounded by the hard candidate ceiling.
        depth: usize,
    },
    /// This exact leaf returned a successful cryptographic verification.
    Verified(&'a dyn VerifyingKey),
}

pub(super) fn observed_leaf<F, O>(
    key: &dyn VerifyingKey,
    observer: &mut O,
    verify_leaf: &F,
) -> Result<bool, DsigError>
where
    F: Fn(&dyn VerifyingKey) -> Result<bool, DsigError>,
    O: FnMut(KeyVerificationEvent<'_>) -> Result<(), DsigError> + ?Sized,
{
    let mut admitted = 0;
    let mut observer_refused = false;
    let result = observed_at_depth(
        key,
        &mut |event| {
            if observer_refused {
                return Err(MemoryError::WorkExceeded.into());
            }
            let result = observer(event);
            if matches!(
                result,
                Err(DsigError::SharedExecution(MemoryError::WorkExceeded))
            ) {
                observer_refused = true;
            }
            result
        },
        verify_leaf,
        0,
        &mut admitted,
    );
    // A composite may recover from a visitor error, but cannot recover capacity
    // after a terminal hard refusal and report an unchecked later success.
    if observer_refused || admitted > crate::hard_limits::KEY_CANDIDATE_CEILING {
        return Err(MemoryError::WorkExceeded.into());
    }
    result
}

fn observed_at_depth<F, O>(
    key: &dyn VerifyingKey,
    observer: &mut O,
    verify_leaf: &F,
    depth: usize,
    admitted: &mut usize,
) -> Result<bool, DsigError>
where
    F: Fn(&dyn VerifyingKey) -> Result<bool, DsigError>,
    O: FnMut(KeyVerificationEvent<'_>) -> Result<(), DsigError> + ?Sized,
{
    if depth == crate::hard_limits::KEY_CANDIDATE_CEILING
        || *admitted >= crate::hard_limits::KEY_CANDIDATE_CEILING
    {
        *admitted = crate::hard_limits::KEY_CANDIDATE_CEILING + 1;
        return Err(MemoryError::WorkExceeded.into());
    }
    *admitted += 1;
    observer(KeyVerificationEvent::BeforeCandidate { depth })?;
    if let Some(result) = key.verify_candidate_keys(&mut |candidate| {
        observed_at_depth(candidate, observer, verify_leaf, depth + 1, admitted)
    })? {
        return Ok(result);
    }
    let verified = verify_leaf(key)?;
    if verified {
        observer(KeyVerificationEvent::Verified(key))?;
    }
    Ok(verified)
}

/// Reads the receipt's public key, exactly one SPKI (RFC 5280 4.1.2.7), under
/// `query` and hands it to `associate` with the execution for key reads and
/// a charge for comparison work. The retained evidence is no document: its
/// own parser session carries only the hard ceilings, and the query's
/// ceilings and account admit every step.
///
/// Key reads follow the reader mechanism: each read is admitted by the source
/// it reads and the query's operation, replacing any foreign source the query
/// was scoped to. Work that reads no source, the comparison itself, is
/// charged to `query` as supplied, under every ceiling it carries.
pub(crate) fn with_actual_key<Q: Work>(
    spki: &[u8],
    query: &Q,
    associate: impl FnOnce(
        PublicKeyInfo<'_>,
        &Execution<'_>,
        &dyn Fn(u64) -> Result<(), MemoryError>,
    ) -> Result<KeyAssociation, DsigError>,
) -> Result<KeyAssociation, DsigError> {
    use structured_asn1::{Encoding, Limits, Parser};
    const FIELD: &str = "subjectPublicKeyInfo";
    let encoding = |error: structured_asn1::Error| {
        refused(&structured_pkix::Error::new(
            structured_pkix::ErrorCode::Encoding(error.code()),
            FIELD,
            error.offset(),
        ))
    };
    // A parser owns an account handle; reading through `query` charges the
    // query's account instead, so this one is never billed.
    let parser = Parser::new(
        Encoding::Der,
        Limits {
            max_depth: crate::hard_limits::ASN1_DEPTH_CEILING,
            max_elements: crate::hard_limits::X509_WORK_CEILING as u64,
            max_element_length: u64::MAX,
            max_work: crate::hard_limits::X509_WORK_CEILING as u64,
        },
        query.memory().clone(),
    );
    // Every Work type reads through one Execution, so each pays the same: a
    // Memory query has no operation ceiling and the hard ceilings stand in.
    let reads = query.execution_for(&parser);
    let mut reader = match reads.read_scoped_source(&parser, spki, 0, Encoding::Der, 0) {
        Ok(reader) => reader,
        Err(error) => return encoding(error),
    };
    let element = match reader.next_element() {
        Ok(Some(element)) => element,
        Ok(None) => return Ok(KeyAssociation::Unproven),
        Err(error) => return encoding(error),
    };
    let actual = match PublicKeyInfo::read_element(&reader, &element, FIELD) {
        Ok(actual) => actual,
        Err(error) => return refused(&error),
    };
    if !reader.is_empty() {
        return Ok(KeyAssociation::Unproven);
    }
    associate(actual, &reader.execution(), &|units| {
        query.charge_work(units)
    })
}

/// A key reader's refusal: a spent query or source allowance stays a typed
/// resource error, while a key the reader cannot read proves nothing.
fn refused(error: &structured_pkix::Error) -> Result<KeyAssociation, DsigError> {
    if !error.is_resource() {
        return Ok(KeyAssociation::Unproven);
    }
    Err(query_refusal(error).into())
}

/// The spent query allowance a resource refusal of a read charged to that
/// query stands for.
pub(crate) fn query_refusal(error: &structured_pkix::Error) -> MemoryError {
    use structured_asn1::{ErrorCode, Limit};
    // The other limits (work, elements, nesting) are ceilings on admitted work.
    match error.code() {
        structured_pkix::ErrorCode::Encoding(ErrorCode::LimitExceeded(Limit::Memory)) => {
            MemoryError::LimitExceeded
        }
        structured_pkix::ErrorCode::Encoding(ErrorCode::AllocatorExhausted) => {
            MemoryError::OutOfMemory
        }
        structured_pkix::ErrorCode::Encoding(ErrorCode::CapacityOverflow) => {
            MemoryError::CapacityOverflow
        }
        _ => MemoryError::WorkExceeded,
    }
}

#[cfg(any(feature = "aws-lc-fips", feature = "pkcs11"))]
pub(super) fn compare(
    actual: PublicKeyInfo<'_>,
    expected: EffectiveKey<'_>,
    query: &Execution<'_>,
    charge: &dyn Fn(u64) -> Result<(), MemoryError>,
) -> Result<KeyAssociation, DsigError> {
    compare_with_points(actual, expected, query, charge, false)
}

#[cfg(feature = "rustcrypto")]
pub(super) fn compare_rustcrypto(
    actual: PublicKeyInfo<'_>,
    expected: EffectiveKey<'_>,
    query: &Execution<'_>,
    charge: &dyn Fn(u64) -> Result<(), MemoryError>,
) -> Result<KeyAssociation, DsigError> {
    compare_with_points(actual, expected, query, charge, true)
}

#[cfg(feature = "rustcrypto")]
fn compare_with_points(
    actual: PublicKeyInfo<'_>,
    expected: EffectiveKey<'_>,
    query: &Execution<'_>,
    charge: &dyn Fn(u64) -> Result<(), MemoryError>,
    rustcrypto_points: bool,
) -> Result<KeyAssociation, DsigError> {
    // Byte comparisons are linear in both keys and their parameters; admit
    // their complete scans before comparing. Key reads charge as they read.
    let size = actual
        .as_bytes()
        .len()
        .checked_add(expected.key().as_bytes().len())
        .and_then(|size| size.checked_add(expected.parameters().map_or(0, <[u8]>::len)))
        .and_then(|size| size.checked_mul(8))
        .and_then(|size| size.checked_add(256))
        .and_then(|size| u64::try_from(size).ok())
        .ok_or(MemoryError::WorkExceeded)?;
    charge(size)?;
    associate(actual, expected, query, charge, rustcrypto_points)
}

#[cfg(feature = "rustcrypto")]
fn associate(
    actual: PublicKeyInfo<'_>,
    expected: EffectiveKey<'_>,
    query: &Execution<'_>,
    charge: &dyn Fn(u64) -> Result<(), MemoryError>,
    rustcrypto_points: bool,
) -> Result<KeyAssociation, DsigError> {
    use structured_pkix::oid::{EC_PUBLIC_KEY, ED448, ED25519, RSA_ENCRYPTION, RSASSA_PSS};
    let (Some(bits), Some(expected_bits)) = (actual.key_octets(), expected.key().key_octets())
    else {
        return Ok(KeyAssociation::Unproven);
    };
    let actual_algorithm = actual.algorithm();
    let algorithm = expected.key().algorithm();
    let actual_oid = actual_algorithm.algorithm();
    let expected_oid = algorithm.algorithm();
    // RFC 4055 §3.1: PSS parameters are absent or RSASSA-PSS-params, never
    // NULL. PSS does not inherit parameters; retain the original field rather
    // than the generic EffectiveKey projection which treats NULL as absent.
    // https://www.rfc-editor.org/rfc/rfc4055#section-3.1
    let parameters = if expected_oid == RSASSA_PSS {
        algorithm.parameters()
    } else {
        expected.parameters()
    };
    let is_rsa = |oid| oid == RSA_ENCRYPTION || oid == RSASSA_PSS;
    if is_rsa(actual_oid) && is_rsa(expected_oid) {
        return compare_rsa_material(actual, expected, parameters, query);
    }
    if actual_oid != expected_oid {
        return Ok(KeyAssociation::Unproven);
    }
    if actual_oid.as_bytes() == crate::xmldsig::pkix::ID_DSA {
        return compare_dsa_material(actual, expected, query);
    }
    if actual_oid == EC_PUBLIC_KEY {
        return compare_ec_material(actual, expected, query, charge, rustcrypto_points);
    }
    #[cfg(feature = "experimental-pq")]
    if rustcrypto_points
        && let Some(algorithm) = crate::xmldsig::PqAlgorithm::from_oid(actual_oid.as_bytes())
    {
        // RFC 9881 §§2,4 / RFC 9909 §§3,5 require absent parameters and
        // fixed-width raw public encodings. Validate both before byte equality;
        // identical malformed encodings do not establish key association.
        // https://www.rfc-editor.org/rfc/rfc9881.html#section-4
        // https://www.rfc-editor.org/rfc/rfc9909.html#section-5
        return Ok(
            if actual_algorithm.parameters().is_some()
                || expected.key().algorithm().parameters().is_some()
                || parameters.is_some()
                || !valid_pq_public_encoding(algorithm, bits)
                || !valid_pq_public_encoding(algorithm, expected_bits)
            {
                KeyAssociation::Unproven
            } else if bits == expected_bits {
                KeyAssociation::Same
            } else {
                KeyAssociation::Mismatch
            },
        );
    }
    if rustcrypto_points && (actual_oid == ED25519 || actual_oid == ED448) {
        // RFC 8410 §§3–4 requires absent parameters and encoded public-key
        // octets; RFC 8032 §§5.1.3/5.2.3 defines their point encoding. Decode
        // only inside the selected RustCrypto provider, never as native fallback.
        // https://www.rfc-editor.org/rfc/rfc8410#section-4
        // https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3
        // EffectiveKey's generic effective projection treats NULL as absent;
        // the original encoding is still governed by RFC 8410 §3.
        // https://www.rfc-editor.org/rfc/rfc8410#section-3
        if actual_algorithm.parameters().is_some()
            || expected.key().algorithm().parameters().is_some()
            || parameters.is_some()
        {
            return Ok(KeyAssociation::Unproven);
        }
        return compare_edwards_points(actual_oid == ED25519, bits, expected_bits, charge);
    }
    if actual_algorithm.parameters() != parameters {
        // RFC 5280 §6.1.3 preserves effective working parameters. Method
        // compatibility alone does not prove equal PSS restrictions or groups.
        // https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3
        return Ok(KeyAssociation::Unproven);
    }
    // Exact original algorithm, effective parameters and public octets prove
    // association without re-encoding, fingerprints or another signature check.
    Ok(if bits == expected_bits {
        KeyAssociation::Same
    } else {
        KeyAssociation::Unproven
    })
}

#[cfg(feature = "rustcrypto")]
#[inline]
fn compare_ec_material(
    actual: PublicKeyInfo<'_>,
    expected: EffectiveKey<'_>,
    query: &Execution<'_>,
    charge: &dyn Fn(u64) -> Result<(), MemoryError>,
    rustcrypto_points: bool,
) -> Result<KeyAssociation, DsigError> {
    use structured_pkix::key::ec::{self, Curve};
    // RFC 5480 §2.1.1.1 namedCurve identifiers, as OID content octets.
    const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
    // The curve in force is the key's own namedCurve or, written absent or
    // NULL, the one inherited along the path (RFC 5280 §6.1.4 (e)). The
    // reader takes an inherited curve where its issuer wrote it, under that
    // certificate's parser session as well as the query.
    // https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
    let left = match ec::read(EffectiveKey::standing(actual), query) {
        Ok(key) => key,
        Err(error) => return refused(&error),
    };
    let right = match ec::read(expected, query) {
        Ok(key) => key,
        Err(error) => return refused(&error),
    };
    // RFC 5480 §2.1.1 admits only namedCurve in PKIX; another choice, or
    // another named curve, leaves the comparison unproven.
    // https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1
    let (Curve::Named(curve), Curve::Named(expected_curve)) = (left.curve(), right.curve()) else {
        return Ok(KeyAssociation::Unproven);
    };
    let curve = curve.as_bytes();
    if curve != expected_curve.as_bytes() {
        return Ok(KeyAssociation::Unproven);
    }
    let (bits, expected_bits) = (left.as_bytes(), right.as_bytes());
    // SEC1 v2 §2.3.3: both coordinates of a point on a curve have the curve's
    // field width, which the reader cannot know. An encoding of another width
    // is no key of this curve, even written identically on both sides.
    // https://www.secg.org/sec1-v2.pdf
    let width = if curve == P256 {
        32
    } else if curve == P384 {
        48
    } else if curve == P521 {
        66
    } else {
        // A curve this build does not know: only identical encodings prove.
        return Ok(if bits == expected_bits {
            KeyAssociation::Same
        } else {
            KeyAssociation::Unproven
        });
    };
    if left.point().coordinate_len() != width || right.point().coordinate_len() != width {
        return Ok(KeyAssociation::Unproven);
    }
    if !rustcrypto_points {
        // The native API offers no point decoder, and no software fallback
        // stands in: only identical encodings prove.
        return Ok(if bits == expected_bits {
            KeyAssociation::Same
        } else {
            KeyAssociation::Unproven
        });
    }
    // RFC 5480 §2.2 permits compressed/uncompressed points; a point must lie
    // on the curve to be a key. Only the selected RustCrypto provider uses
    // its own point decoder here.
    // https://www.rfc-editor.org/rfc/rfc5480#section-2.2
    macro_rules! compare_points {
        ($curve:ty, $bits:expr) => {{
            // Each fixed-width point decoding has a fixed field-arithmetic
            // admission, independent of XML length.
            charge($bits * $bits * 8)?;
            let Ok(left) = <$curve>::from_sec1_bytes(bits) else {
                return Ok(KeyAssociation::Unproven);
            };
            if bits == expected_bits {
                // An identical valid encoding reuses the first decode.
                KeyAssociation::Same
            } else {
                charge($bits * $bits * 8)?;
                match <$curve>::from_sec1_bytes(expected_bits) {
                    Ok(right) if left == right => KeyAssociation::Same,
                    Ok(_) => KeyAssociation::Mismatch,
                    Err(_) => KeyAssociation::Unproven,
                }
            }
        }};
    }
    // Every other curve returned above.
    Ok(if curve == P256 {
        compare_points!(p256::PublicKey, 256)
    } else if curve == P384 {
        compare_points!(p384::PublicKey, 384)
    } else {
        compare_points!(p521::PublicKey, 521)
    })
}

#[cfg(feature = "rustcrypto")]
#[inline]
fn compare_rsa_material(
    actual: PublicKeyInfo<'_>,
    expected: EffectiveKey<'_>,
    parameters: Option<&[u8]>,
    query: &Execution<'_>,
) -> Result<KeyAssociation, DsigError> {
    use structured_pkix::oid::{RSA_ENCRYPTION, RSASSA_PSS};
    const NULL: &[u8] = &[0x05, 0x00];
    // RFC 3279 §2.3.1: RSA key identity consists of n and e. Omitted
    // versus NULL parameters are tolerated by the existing RSA codec.
    // https://www.rfc-editor.org/rfc/rfc3279#section-2.3.1
    let actual_algorithm = actual.algorithm();
    let actual_oid = actual_algorithm.algorithm();
    let actual_parameters = actual_algorithm.parameters();
    let expected_oid = expected.key().algorithm().algorithm();
    // A whole constructed SEQUENCE parameter starts with its DER tag octet.
    let sequence = |value: &[u8]| value.first() == Some(&0x30);
    if (actual_oid == RSA_ENCRYPTION && !actual_algorithm.has_no_parameters())
        || (expected_oid == RSA_ENCRYPTION && parameters.is_some_and(|value| value != NULL))
        || (actual_oid == RSASSA_PSS && actual_parameters.is_some_and(|value| !sequence(value)))
        || (expected_oid == RSASSA_PSS && parameters.is_some_and(|value| !sequence(value)))
    {
        return Ok(KeyAssociation::Unproven);
    }
    let left = match structured_pkix::key::rsa::read(actual, query) {
        Ok(key) => key,
        Err(error) => return refused(&error),
    };
    let right = match structured_pkix::key::rsa::read(expected.key(), query) {
        Ok(key) => key,
        Err(error) => return refused(&error),
    };
    let components = if left.modulus().as_bytes() == right.modulus().as_bytes()
        && left.exponent().as_bytes() == right.exponent().as_bytes()
    {
        KeyAssociation::Same
    } else {
        KeyAssociation::Mismatch
    };
    // RFC 4055 §3.3 constrains PSS use independently of n/e. Comparing
    // components across rsaEncryption/PSS can prove a different key, but
    // equal components do not prove equal effective algorithm restrictions.
    // This Same/Mismatch/Unproven classification is product reporting.
    // https://www.rfc-editor.org/rfc/rfc4055#section-3.3
    Ok(
        if components == KeyAssociation::Same
            && (actual_oid != expected_oid
                || (actual_oid == RSASSA_PSS && actual_parameters != parameters))
        {
            KeyAssociation::Unproven
        } else {
            components
        },
    )
}

#[cfg(feature = "rustcrypto")]
#[inline]
fn compare_dsa_material(
    actual: PublicKeyInfo<'_>,
    expected: EffectiveKey<'_>,
    query: &Execution<'_>,
) -> Result<KeyAssociation, DsigError> {
    use structured_pkix::key::dsa;
    // RFC 3279 §2.3.2: y alone is not a DSA key; the effective p/q/g
    // may come from the checked path rather than the subject's SPKI, and
    // are then read under that certificate's parser session.
    // https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
    let actual = match dsa::read(EffectiveKey::standing(actual), query) {
        Ok(key) => key,
        Err(error) => return refused(&error),
    };
    let expected = match dsa::read(expected, query) {
        Ok(key) => key,
        Err(error) => return refused(&error),
    };
    let (Some(actual_params), Some(expected_params)) = (actual.parameters(), expected.parameters())
    else {
        return Ok(KeyAssociation::Unproven);
    };
    Ok(
        if actual.y().as_bytes() == expected.y().as_bytes()
            && actual_params.p().as_bytes() == expected_params.p().as_bytes()
            && actual_params.q().as_bytes() == expected_params.q().as_bytes()
            && actual_params.g().as_bytes() == expected_params.g().as_bytes()
        {
            KeyAssociation::Same
        } else {
            KeyAssociation::Mismatch
        },
    )
}

#[cfg(feature = "rustcrypto")]
#[inline]
fn compare_edwards_points(
    ed25519: bool,
    bits: &[u8],
    expected_bits: &[u8],
    charge: &dyn Fn(u64) -> Result<(), MemoryError>,
) -> Result<KeyAssociation, DsigError> {
    macro_rules! compare_edwards {
        ($key:ty, $length:expr, $width:expr, $point:ident, $encoded:expr) => {{
            let (Ok(left), Ok(right)) = (
                <&[u8; $length]>::try_from(bits),
                <&[u8; $length]>::try_from(expected_bits),
            ) else {
                return Ok(KeyAssociation::Unproven);
            };
            charge($width * $width * 8)?;
            let Ok(left) = <$key>::from_bytes(left) else {
                return Ok(KeyAssociation::Unproven);
            };
            let $point = left.to_edwards();
            let left = $encoded;
            // Point decoders may accept noncanonical encodings. Such wire
            // aliases are not validated RFC 8032 public-key encodings.
            if left.as_slice() != bits {
                KeyAssociation::Unproven
            } else if bits == expected_bits {
                // Reuse the first decoded point for identical input.
                KeyAssociation::Same
            } else {
                charge($width * $width * 8)?;
                let Ok(right) = <$key>::from_bytes(right) else {
                    return Ok(KeyAssociation::Unproven);
                };
                let $point = right.to_edwards();
                let right = $encoded;
                if right.as_slice() != expected_bits {
                    KeyAssociation::Unproven
                } else {
                    KeyAssociation::Mismatch
                }
            }
        }};
    }
    Ok(if ed25519 {
        compare_edwards!(
            ed25519_dalek::VerifyingKey,
            32,
            256,
            point,
            point.compress().to_bytes()
        )
    } else {
        compare_edwards!(
            ed448_goldilocks::VerifyingKey,
            57,
            448,
            point,
            point.to_affine().compress().0
        )
    })
}

#[cfg(feature = "experimental-pq")]
fn valid_pq_public_encoding(algorithm: crate::xmldsig::PqAlgorithm, bytes: &[u8]) -> bool {
    use crate::rustcrypto_ml_dsa as ml_dsa;
    use crate::xmldsig::PqAlgorithm;
    // FIPS 204 §7.2 Algorithms 22–23: pkDecode is a bijection over the
    // fixed-size rho/t1 encoding (every packed 10-bit coefficient is valid).
    // Admission uses the selected backend's borrowed encoded-key type, not
    // matrix expansion, key cloning or a second signature verification.
    // https://doi.org/10.6028/NIST.FIPS.204
    fn ml<P: ml_dsa::MlDsaParams>(bytes: &[u8]) -> bool {
        <&ml_dsa::EncodedVerifyingKey<P>>::try_from(bytes).is_ok()
    }
    // FIPS 205 §9.1 / RFC 9909 §5: every seed||root of width 2*n is a
    // public encoding; backend-associated width validation needs no copy.
    // https://www.rfc-editor.org/rfc/rfc9909.html#section-5
    fn slh<P: slh_dsa::ParameterSet>(bytes: &[u8]) -> bool {
        <&hybrid_array::Array<u8, P::VkLen>>::try_from(bytes).is_ok()
    }
    match algorithm {
        PqAlgorithm::MlDsa44 => ml::<ml_dsa::MlDsa44>(bytes),
        PqAlgorithm::MlDsa65 => ml::<ml_dsa::MlDsa65>(bytes),
        PqAlgorithm::MlDsa87 => ml::<ml_dsa::MlDsa87>(bytes),
        PqAlgorithm::SlhDsaSha2_128f => slh::<slh_dsa::Sha2_128f>(bytes),
        PqAlgorithm::SlhDsaSha2_128s => slh::<slh_dsa::Sha2_128s>(bytes),
        PqAlgorithm::SlhDsaSha2_192f => slh::<slh_dsa::Sha2_192f>(bytes),
        PqAlgorithm::SlhDsaSha2_192s => slh::<slh_dsa::Sha2_192s>(bytes),
        PqAlgorithm::SlhDsaSha2_256f => slh::<slh_dsa::Sha2_256f>(bytes),
        PqAlgorithm::SlhDsaSha2_256s => slh::<slh_dsa::Sha2_256s>(bytes),
    }
}
