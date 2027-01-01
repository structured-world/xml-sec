//! Identification of the signing certificate and what the signature signs
//! about itself (EN 319 102-1 V1.4.1 §5.2.3).

use super::catalogue::is_same;
use super::chains::{Evidence, inherited_key};
use super::material::{lacks_parameters, readable};
use super::reading::Signed;
use crate::basic::ValidationError;
use crate::{Document, Error};
use structured_asn1::memory::{Memory, MemoryError, Work};
use structured_pkix::Certificate;
use structured_pkix::path::{EffectiveKey, Truncation};
use structured_pkix::temporal::Instant;
use structured_pkix::time::Calendar;
use structured_xades::xml::Access;
use xml_sec::document::NodeIdentity;
use xml_sec::provider::KeyAssociation;
use xml_sec::xmldsig::extension::{
    self, DateTimeLexical, InspectionError, ScalarFact, ScalarType, ScalarValue,
};
use xml_sec::xmldsig::verify::CatalogueError;
use xml_sec::xmldsig::{DsigStatus, FailureReason, LexicalSource};

/// The certificates a signature's signer is looked for among.
pub(super) struct Candidates<'c, 'd> {
    /// Every available certificate, each once.
    pub(super) known: &'c [&'d Certificate<'d>],
    /// The certificates of the signature's own `KeyInfo`.
    pub(super) key_info: &'c [&'d Certificate<'d>],
}

/// A signing certificate and its key, with the parameters the key inherits
/// from the issuer where the certificate leaves them out.
#[derive(Clone, Copy)]
pub(super) struct Identified<'d> {
    pub(super) certificate: &'d Certificate<'d>,
    pub(super) key: EffectiveKey<'d>,
}

/// What the search for a signer came to.
pub(super) struct Search<'d> {
    pub(super) signer: Option<Identified<'d>>,
    /// A bound of the policy stopped it at some certificate, which may be the
    /// signer's although it was passed over.
    pub(super) truncated: bool,
}

/// `certificate` with its key, if that is the one that verified `signature`,
/// or the bound of the policy that kept the key from being found.
fn verified_with<'d, W: Work>(
    document: &Document<'_, '_, '_, '_, W>,
    signature: NodeIdentity,
    certificate: &'d Certificate<'d>,
    evidence: &Evidence<'d>,
) -> Result<Result<Option<Identified<'d>>, Truncation>, Error> {
    let session = document.session();
    let verified = |key| {
        session
            .with_key_association_in(signature, key, evidence.memory, |association| {
                Ok::<_, core::convert::Infallible>(association == KeyAssociation::Same)
            })
            .map_err(|error| match error {
                CatalogueError::Processing(error) => error.into(),
                CatalogueError::Visitor(never) => match never {},
            })
    };
    let standing = EffectiveKey::standing(certificate.tbs().public_key());
    let key = if verified(standing)? {
        Ok(Some(standing))
    } else if lacks_parameters(standing) {
        inherited_key(session, certificate, evidence, verified)?
    } else {
        Ok(None)
    };
    Ok(key.map(|key| key.map(|key| Identified { certificate, key })))
}

/// The signer of a signature some key verified: the certificate with that key
/// which a signed reference names. Signed properties without a reference leave
/// only what `KeyInfo` carries. Without signed properties it is any available
/// certificate with that key, one of `KeyInfo` first (EN 319 102-1 V1.4.1
/// §5.2.3.4). A CA the references also name is no signer.
///
/// Where the key did not verify the value (`status`), nothing the signature
/// signs is read, and the end certificate of `KeyInfo` is the one whose
/// signature failed. Where no key was found, no certificate took part in the
/// verification and none is known to be the signer's.
pub(super) fn identify<'d, 'a, 'v, 's, 'i, W: Work>(
    document: &Document<'a, 'v, 's, 'i, W>,
    signature: NodeIdentity,
    signed: Option<&Signed<'a, 'v, 's, 'i, W>>,
    candidates: &Candidates<'_, 'd>,
    status: &DsigStatus,
    evidence: &Evidence<'d>,
) -> Result<Search<'d>, ValidationError> {
    let memory = evidence.memory;
    let mut search = Search {
        signer: None,
        truncated: false,
    };
    match status {
        DsigStatus::Invalid(FailureReason::KeyNotFound) => return Ok(search),
        DsigStatus::Invalid(FailureReason::SignatureMismatch) => {
            let leaf = leaf(candidates.key_info, memory)?;
            search.signer = leaf.map(|certificate| Identified {
                certificate,
                key: EffectiveKey::standing(certificate.tbs().public_key()),
            });
            return Ok(search);
        }
        _ => {}
    }
    let named = signed.filter(|signed| signed.references() != 0);
    let pools: [&[&'d Certificate<'d>]; 2] = match (signed, named) {
        (_, Some(_)) => [candidates.known, &[]],
        // Without a reference these properties protect the certificate by
        // signing the `KeyInfo` that carries it (ETSI TS 101 903 §7.2.2).
        (Some(_), None) => [candidates.key_info, &[]],
        (None, None) => [candidates.key_info, candidates.known],
    };
    for certificate in pools.into_iter().flatten().copied() {
        let found = verified_with(document, signature, certificate, evidence)?;
        search.truncated |= found.is_err();
        let Ok(Some(identified)) = found else {
            continue;
        };
        let Some(named) = named else {
            search.signer = Some(identified);
            return Ok(search);
        };
        for index in 0..named.references() {
            if named.names(document, index, identified, memory)? {
                search.signer = Some(identified);
                return Ok(search);
            }
        }
    }
    Ok(search)
}

/// The certificate of `certificates` that issues none of the others.
fn leaf<'d>(
    certificates: &[&'d Certificate<'d>],
    memory: &Memory,
) -> Result<Option<&'d Certificate<'d>>, Error> {
    for candidate in certificates.iter().copied() {
        let mut issues = false;
        for other in certificates {
            if is_same(other.as_bytes(), candidate.as_bytes(), memory)? {
                continue;
            }
            let subject = candidate.tbs().subject();
            issues |= readable(other.tbs().issuer().matches(subject, memory))?.unwrap_or(false);
        }
        if !issues {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// The signed claim of when the signature was made, as an instant; none for
/// one that is malformed or names no timezone, which places it nowhere.
pub(super) fn claimed_time<'a, 'v, 's, 'i, W: Work>(
    document: &Document<'a, 'v, 's, 'i, W>,
    signed: &Signed<'a, 'v, 's, 'i, W>,
    access: &Access<'_, Document<'a, 'v, 's, 'i, W>, W>,
) -> Result<Option<Instant>, ValidationError> {
    let Some(node) = signed.time(access)? else {
        return Ok(None);
    };
    extension::with_scalar(
        document.session().view(),
        node,
        LexicalSource::SimpleContent,
        ScalarType::DateTime,
        access.execution(),
        |inspection| match inspection.fact {
            ScalarFact::Value(ScalarValue::DateTime(value)) => instant(&value, access.execution()),
            _ => Ok(None),
        },
    )
    .map_err(|error| match error {
        InspectionError::Processing(error) => Error::from(error).into(),
        InspectionError::Visitor(error) => Error::from(error).into(),
    })
}

/// The seconds of 400 years, after which the Gregorian calendar repeats.
const CYCLE: i64 = 146_097 * 86_400;

/// The instant a `dateTime` with a timezone names, to the nanosecond, or none
/// outside the representable range and for a second of 60 that does not end a
/// UTC day.
fn instant(
    value: &DateTimeLexical<'_>,
    execution: &impl Work,
) -> Result<Option<Instant>, MemoryError> {
    let (Ok(digits), Some(offset)) = (value.year_digits.parse::<i64>(), value.timezone_minutes)
    else {
        return Ok(None);
    };
    // XML Schema 1.0 Part 2 §3.2.7 has no year 0000: -0001 is the year before
    // 0001, which the calendar counts as 0.
    let year = if value.negative_year {
        1 - digits
    } else {
        digits
    };
    // XML Schema 1.0 Part 2 §3.2.7.1: 24:00:00 is the first instant of the
    // next day, which is midnight of this one in a zone a day behind.
    let (hour, offset) = match value.hour {
        24 => (0, offset - 24 * 60),
        hour => (hour, offset),
    };
    let mut nanos = 0;
    let mut unit = 100_000_000;
    for digit in value.fraction_digits.unwrap_or_default().bytes().take(9) {
        nanos += u32::from(digit - b'0') * unit;
        unit /= 10;
    }
    // The calendar takes years of four digits, the schema any: the same date
    // of the first cycle, moved by whole ones.
    let label = Calendar {
        year: year.rem_euclid(400),
        month: value.month,
        day: value.day,
        hour,
        minute: value.minute,
        second: value.second,
        nanos,
    };
    let within = label.instant_at_minutes(offset, execution)?;
    Ok(within.and_then(|within| {
        // The first cycle began before 1970, so the cycles alone may be past
        // the last second where the sum is not.
        let moved = i128::from(year.div_euclid(400)) * i128::from(CYCLE);
        let seconds = i64::try_from(moved + i128::from(within.seconds())).ok()?;
        if within.is_leap_second() {
            Instant::leap_after(seconds, nanos)
        } else {
            Instant::new(seconds, nanos)
        }
    }))
}
