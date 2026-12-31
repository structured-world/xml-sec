//! Identification of the signing certificate and what the signature signs
//! about itself (EN 319 102-1 V1.4.1 §5.2.3).

use super::fault::is_refused;
use super::material::readable;
use crate::basic::ValidationError;
use crate::{Document, Error};
use alloc::boxed::Box;
use structured_asn1::memory::{Memory, OwnedVec, Work};
use structured_ltv::validation::{Element, Elements};
use structured_pkix::Certificate;
use structured_pkix::path::EffectiveKey;
use structured_pkix::temporal::Instant;
use structured_xades::binary;
use structured_xades::certificate::{self, Agreement, DigestError};
use structured_xades::prepare::Prepared;
use structured_xades::properties::{self, ClaimedTimeBinding, ClaimedTimeError};
use structured_xades::xml::Access;
use xml_sec::document::NodeIdentity;
use xml_sec::provider::KeyAssociation;
use xml_sec::xmldsig::LexicalSource;
use xml_sec::xmldsig::extension::{
    self, DateTimeLexical, InspectionError, ScalarFact, ScalarType, ScalarValue,
};
use xml_sec::xmldsig::verify::CatalogueError;

/// The certificates a signature's signer is looked for among.
pub(super) struct Candidates<'c, 'd> {
    /// Every available certificate, each once.
    pub(super) known: &'c [&'d Certificate<'d>],
    /// The certificates of the signature's own `KeyInfo`.
    pub(super) key_info: &'c [&'d Certificate<'d>],
}

/// Whether the signed reference `index` names `certificate` by its digest. A
/// reference under a digest the policy refuses names none.
fn names<W: Work>(
    document: &Document<'_, '_, '_, '_, W>,
    prepared: &Prepared<Document<'_, '_, '_, '_, W>>,
    index: usize,
    certificate: &Certificate<'_>,
    memory: &Memory,
) -> Result<bool, ValidationError> {
    let compared = certificate::compare(
        document,
        prepared.certificates(),
        index,
        certificate,
        document,
        memory,
    );
    match compared {
        Ok(agreement) => Ok(agreement == Agreement::Matches),
        Err(binary::Error::Callback {
            cause: DigestError::Provider(Error::Verification(error)),
            ..
        }) if is_refused(&error) => Ok(false),
        Err(error) => Err(ValidationError::Certificate(Box::new(
            certificate::CheckError::Digest(error),
        ))),
    }
}

/// Whether the key that verified `signature` is `certificate`'s.
fn verified_with<W: Work>(
    document: &Document<'_, '_, '_, '_, W>,
    signature: NodeIdentity,
    certificate: &Certificate<'_>,
    memory: &Memory,
) -> Result<bool, Error> {
    let key = EffectiveKey::standing(certificate.tbs().public_key());
    document
        .session()
        .with_key_association_in(signature, key, memory, |association| {
            Ok::<_, core::convert::Infallible>(association == KeyAssociation::Same)
        })
        .map_err(|error| match error {
            CatalogueError::Processing(error) => error.into(),
            CatalogueError::Visitor(never) => match never {},
        })
}

/// The signer of a signature whose value `authenticated` says some key
/// verified: the certificate with that key which a signed reference names, or
/// which `KeyInfo` carries when the signature signs no reference. A CA the
/// references also name is no signer, and a certificate only a changed
/// reference could have named is none either.
///
/// Without a verified value the references alone identify it (§5.2.3.4): the
/// named certificate that issues none of the others, unless one of them names
/// a certificate that is not available and may be the signer itself.
pub(super) fn identify<'d, W: Work>(
    document: &Document<'_, '_, '_, '_, W>,
    signature: NodeIdentity,
    prepared: Option<&Prepared<Document<'_, '_, '_, '_, W>>>,
    candidates: &Candidates<'_, 'd>,
    authenticated: bool,
    memory: &Memory,
) -> Result<Option<&'d Certificate<'d>>, ValidationError> {
    let references = prepared.map_or(0, |prepared| prepared.certificates().entries().len());
    if authenticated {
        let pool = if references == 0 {
            candidates.key_info
        } else {
            candidates.known
        };
        for certificate in pool.iter().copied() {
            if !verified_with(document, signature, certificate, memory)? {
                continue;
            }
            let Some(prepared) = prepared else {
                return Ok(Some(certificate));
            };
            for index in 0..references {
                if names(document, prepared, index, certificate, memory)? {
                    return Ok(Some(certificate));
                }
            }
        }
        return Ok(None);
    }
    let Some(prepared) = prepared else {
        return Ok(leaf(candidates.key_info, memory)?);
    };
    let mut named: OwnedVec<&'d Certificate<'d>, _> = memory.vector();
    for index in 0..references {
        let before = named.len();
        for certificate in candidates.known.iter().copied() {
            if names(document, prepared, index, certificate, memory)? {
                named.try_push(certificate).map_err(Error::from)?;
            }
        }
        if named.len() == before {
            return Ok(None);
        }
    }
    Ok(leaf(&named, memory)?)
}

/// The certificate of `certificates` that issues none of the others.
fn leaf<'d>(
    certificates: &[&'d Certificate<'d>],
    memory: &Memory,
) -> Result<Option<&'d Certificate<'d>>, Error> {
    for candidate in certificates.iter().copied() {
        let mut issues = false;
        for other in certificates {
            if other.as_bytes() == candidate.as_bytes() {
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
pub(super) fn claimed_time<W: Work>(
    document: &Document<'_, '_, '_, '_, W>,
    prepared: &Prepared<Document<'_, '_, '_, '_, W>>,
    access: &Access<'_, Document<'_, '_, '_, '_, W>, W>,
) -> Result<Option<Instant>, ValidationError> {
    let node = match properties::check_time(prepared.signed(), access) {
        Ok(ClaimedTimeBinding::Bound(time)) => time.node(),
        Ok(ClaimedTimeBinding::Unproven { .. }) => return Ok(None),
        Err(ClaimedTimeError::Foreign { .. }) => return Err(Error::Changed.into()),
        Err(ClaimedTimeError::Access(cause)) => {
            return Err(ValidationError::Prepare(Box::new(
                structured_xades::prepare::Error::Access(cause),
            )));
        }
    };
    extension::with_scalar(
        document.session().view(),
        node,
        LexicalSource::SimpleContent,
        ScalarType::DateTime,
        access.execution(),
        |inspection| {
            Ok::<_, core::convert::Infallible>(match inspection.fact {
                ScalarFact::Value(ScalarValue::DateTime(value)) => instant(&value),
                _ => None,
            })
        },
    )
    .map_err(|error| match error {
        InspectionError::Processing(error) => Error::from(error).into(),
        InspectionError::Visitor(never) => match never {},
    })
}

/// The instant a `dateTime` with a timezone names, to the nanosecond, or none
/// outside the representable range.
fn instant(value: &DateTimeLexical<'_>) -> Option<Instant> {
    let digits: i64 = value.year_digits.parse().ok()?;
    let year = if value.negative_year { -digits } else { digits };
    let days = days_from_civil(year, value.month, value.day)?;
    let offset = i64::from(value.timezone_minutes?).checked_mul(60)?;
    let of_day =
        i64::from(value.hour) * 3600 + i64::from(value.minute) * 60 + i64::from(value.second);
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(of_day)?
        .checked_sub(offset)?;
    let mut nanoseconds = 0_u32;
    let mut unit = 100_000_000;
    for digit in value.fraction_digits.unwrap_or_default().bytes().take(9) {
        nanoseconds += u32::from(digit - b'0') * unit;
        unit /= 10;
    }
    Instant::new(seconds, nanoseconds)
}

/// Days from 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: u8, day: u8) -> Option<i64> {
    let (month, day) = (i64::from(month), i64::from(day));
    let year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let of_cycle = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era.checked_mul(146_097)?.checked_add(of_cycle - 719_468)
}

/// The signed elements whose own checks held, for the caller's element
/// constraints (§5.2.8.4). A signature policy is not among them: nothing here
/// processes one.
pub(super) fn elements<W: Work>(
    prepared: &Prepared<Document<'_, '_, '_, '_, W>>,
    claimed_time: bool,
    content_timestamp: bool,
) -> Elements {
    // An identified signer is one a reference names, when there is one.
    let signer_named = !prepared.certificates().entries().is_empty();
    [
        (Element::SigningCertificate, signer_named),
        (Element::ClaimedSigningTime, claimed_time),
        (Element::ContentTimestamp, content_timestamp),
        (Element::ContentType, !prepared.formats().is_empty()),
        (Element::CommitmentType, !prepared.commitments().is_empty()),
        (Element::SignerLocation, prepared.signed().place().is_some()),
        (Element::SignerAttributes, prepared.roles().is_some()),
    ]
    .into_iter()
    .filter(|(_, present)| *present)
    .fold(Elements::NONE, |elements, (element, _)| {
        elements.with(element)
    })
}
