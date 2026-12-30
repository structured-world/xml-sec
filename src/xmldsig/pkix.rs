//! Adapter-owned execution domain for the published ASN.1 and PKIX mechanisms.

use alloc::{borrow::ToOwned, string::String, sync::Arc, vec::Vec};
use core::cell::Cell;

use structured_asn1::memory::{Memory, MemoryAccount, MemoryError, OwnedVec, Work};
use structured_asn1::{Encoding, Limits, Parser};
use structured_pkix::Certificate;

use super::x509::X509ChainError;
use crate::policy::{PolicyViolation, ResourcePolicy, resource_name};

mod crl_issuer;
pub(crate) use crl_issuer::CrlEvidence;
use crl_issuer::{CrlAuthority, CrlProof};

/// A certificate path's source bytes; display projections are not authority.
/// Both parsed public data and private borrowed pools use this same view.
pub(crate) trait X509DataSource {
    fn certificate_count(&self) -> usize;
    fn certificate(&self, index: usize) -> Option<&[u8]>;
    fn chain(&self) -> &[usize];
    fn crls(&self) -> &[Vec<u8>];

    fn encoded_certificates(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        (0..self.certificate_count())
            .map(|index| self.certificate(index).expect("source index is in range"))
    }
}

impl X509DataSource for super::X509DataInfo {
    fn certificate_count(&self) -> usize {
        self.certificates.len()
    }
    fn certificate(&self, index: usize) -> Option<&[u8]> {
        self.certificates.get(index).map(Vec::as_slice)
    }
    fn chain(&self) -> &[usize] {
        &self.certificate_chain
    }
    fn crls(&self) -> &[Vec<u8>] {
        &self.crls
    }
}

enum XmlNameText<'a> {
    Borrowed(&'a str),
    Rewritten(structured_asn1::memory::OwnedString),
}

impl XmlNameText<'_> {
    fn text<'a>(&'a self, memory: &Memory) -> Result<&'a str, X509ChainError> {
        match self {
            Self::Borrowed(text) => Ok(text),
            Self::Rewritten(text) => text.as_str(memory).map_err(|reason| {
                X509ChainError::Processing(structured_pkix::Error::resource(
                    reason,
                    "name.selector",
                    0,
                ))
            }),
        }
    }
}

fn xml_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn escaped_at(bytes: &[u8], at: usize) -> bool {
    let mut start = at;
    while start > 0 && bytes[start - 1] == b'\\' {
        start -= 1;
    }
    (at - start) % 2 == 1
}

fn xml_name_pieces(
    text: &str,
    mut emit: impl FnMut(&str) -> Result<(), X509ChainError>,
) -> Result<bool, X509ChainError> {
    let bytes = text.as_bytes();
    let mut start = 0;
    while start < bytes.len() && xml_whitespace(bytes[start]) {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start && xml_whitespace(bytes[end - 1]) && !escaped_at(bytes, end - 1) {
        end -= 1;
    }
    let mut changed = start != 0 || end != bytes.len();
    let mut piece = |segment: &str| -> Result<bool, X509ChainError> {
        let input = segment.as_bytes();
        let mut index = 0;
        while index < input.len() {
            if input[index] == b'\\' {
                index += 2;
                continue;
            }
            if input[index] == b'=' {
                // XMLDSig's recommended textual form historically accepts
                // this alias; the shared RFC 4514 codec uses emailAddress.
                let alias = segment[..index].eq_ignore_ascii_case("EMAIL");
                if alias {
                    emit("emailAddress")?;
                }
                // Preserve a historically accepted leading value space by
                // expressing it as RFC 4514's escaped space, not by deleting it.
                if index + 1 < input.len() && input[index + 1] == b' ' {
                    emit(if alias { "=" } else { &segment[..=index] })?;
                    emit("\\")?;
                    emit(&segment[index + 1..])?;
                    return Ok(true);
                }
                if alias {
                    emit(&segment[index..])?;
                    return Ok(true);
                }
                break;
            }
            index += 1;
        }
        emit(segment)?;
        Ok(false)
    };
    let mut at = start;
    let mut segment = start;
    while at < end {
        if bytes[at] == b'\\' {
            at += 2;
            continue;
        }
        if matches!(bytes[at], b',' | b'+') {
            let mut cut = at;
            while cut > segment && xml_whitespace(bytes[cut - 1]) && !escaped_at(bytes, cut - 1) {
                cut -= 1;
            }
            changed |= piece(&text[segment..cut])?;
            changed |= piece(&text[at..=at])?;
            let previous = at + 1;
            at = previous;
            while at < end && xml_whitespace(bytes[at]) {
                at += 1;
            }
            // Track removals separately from inserted escapes; equal lengths
            // do not prove that the source was already canonical.
            if cut != previous - 1 || at != previous {
                changed = true;
            }
            segment = at;
        } else {
            at += 1;
        }
    }
    changed |= piece(&text[segment..end])?;
    Ok(changed)
}

/// `text` in the surface `syntax`, written to `emit` as RFC 4514; `false`
/// when it does not read in that syntax, so the strict reader refuses the
/// original. Values are written with every space, `#` and special escaped,
/// which RFC 4514 3 `pair` allows anywhere and the RFC 4518 match reads as
/// the same value.
///
/// This is an XML input adapter, not a second name reader: the surface
/// syntaxes are the readings of the `X509SubjectName` and `X509IssuerName`
/// text `XMLDSig` carries (libxmlsec1's, and EU DSS's for `XAdES`), and the one
/// shared reader, `structured_pkix::name::Selector`, parses and matches the
/// RFC 4514 string this writes.
fn surface_name_pieces(
    text: &str,
    syntax: crate::policy::X509NameSyntax,
    mut emit: impl FnMut(&str) -> Result<(), X509ChainError>,
) -> Result<bool, X509ChainError> {
    use crate::policy::X509NameSyntax;
    let eu_dss = syntax == X509NameSyntax::EuDss;
    // libxmlsec1 reads `;` inside a value; RFC 1779, which EU DSS reads,
    // separates RDNs with it.
    let separator = |byte: u8| byte == b',' || byte == b'+' || (eu_dss && byte == b';');
    let bytes = text.as_bytes();
    let skip = |mut at: usize| {
        while at < bytes.len() && xml_whitespace(bytes[at]) {
            at += 1;
        }
        at
    };
    let mut at = skip(0);
    if at == bytes.len() {
        return Ok(false);
    }
    loop {
        let start = at;
        while at < bytes.len() && bytes[at] != b'=' {
            if separator(bytes[at]) || bytes[at] == b'"' {
                return Ok(false);
            }
            at += if bytes[at] == b'\\' { 2 } else { 1 };
        }
        if at >= bytes.len() {
            return Ok(false);
        }
        let mut kind =
            text[start..at].trim_matches(|c: char| c.is_ascii() && xml_whitespace(c as u8));
        // RFC 1779 2.3 names an attribute by its dotted OID after `OID.`.
        // Compared as bytes: the type is untrusted text, and an ASCII prefix
        // ends on a character boundary, so slicing after it is sound.
        if eu_dss && kind.len() > 4 && kind.as_bytes()[..4].eq_ignore_ascii_case(b"oid.") {
            kind = &kind[4..];
        }
        if kind.is_empty() {
            return Ok(false);
        }
        emit(kind)?;
        emit("=")?;
        // RFC 4514 2.4 lets only a space stand unescaped after '=', which
        // libxmlsec1 skips; any other white space there is escaped and so is
        // part of the value. Java's RFC 1779 reader, EU DSS's, skips any.
        at = if eu_dss {
            skip(at + 1)
        } else {
            let mut after = at + 1;
            while after < bytes.len() && bytes[after] == b' ' {
                after += 1;
            }
            after
        };
        // libxmlsec1 keeps a name as a zero-terminated string, so it refuses
        // a hex escape of a zero octet; EU DSS reads as Java does.
        let refuse_zero = !eu_dss;
        let value = if at < bytes.len() && bytes[at] == b'"' {
            surface_quoted_value(text, at + 1, eu_dss, &mut emit)?.map(skip)
        } else {
            surface_unquoted_value(text, at, separator, refuse_zero, &mut emit)?
        };
        let Some(next) = value else {
            return Ok(false);
        };
        at = next;
        if at < bytes.len() && !separator(bytes[at]) {
            return Ok(false);
        }
        if at >= bytes.len() {
            return Ok(true);
        }
        emit(if bytes[at] == b'+' { "+" } else { "," })?;
        at = skip(at + 1);
        if at == bytes.len() {
            return Ok(false);
        }
    }
}

/// The quoted value starting after its opening quote at `at` written to
/// `emit` with every character RFC 4514 needs escaped; the position after the
/// closing quote, or `None` when the quote or an escape is unterminated.
///
/// A backslash before two hexadecimal digits names an octet and is kept as
/// the RFC 4514 3 `hexpair` it is; libxmlsec1's escaped-string reader and
/// Java's `sun.security.x509.AVA` read it so inside quotes too. A backslash before one
/// hexadecimal digit and anything else is refused, as libxmlsec1 refuses it.
/// Before any other character libxmlsec1 drops the backslash, while Java,
/// which EU DSS (`eu_dss`) reads with, takes only an RFC 1779 special there
/// and refuses the rest.
fn surface_quoted_value(
    text: &str,
    at: usize,
    eu_dss: bool,
    emit: &mut impl FnMut(&str) -> Result<(), X509ChainError>,
) -> Result<Option<usize>, X509ChainError> {
    let mut chars = text[at..].char_indices();
    while let Some((offset, c)) = chars.next() {
        let c = match c {
            '"' => return Ok(Some(at + offset + 1)),
            '\\' => match chars.next() {
                Some((_, high)) if high.is_ascii_hexdigit() => {
                    let Some((_, low)) = chars.next().filter(|(_, low)| low.is_ascii_hexdigit())
                    else {
                        return Ok(None);
                    };
                    if !eu_dss && high == '0' && low == '0' {
                        return Err(zero_escape());
                    }
                    emit("\\")?;
                    emit(high.encode_utf8(&mut [0; 4]))?;
                    emit(low.encode_utf8(&mut [0; 4]))?;
                    continue;
                }
                // Java's `AVA` specialChars1779.
                Some((_, next))
                    if eu_dss
                        && !matches!(
                            next,
                            ',' | '=' | '\n' | '+' | '<' | '>' | '#' | ';' | '\\' | '"'
                        ) =>
                {
                    return Ok(None);
                }
                Some((_, next)) => next,
                None => return Ok(None),
            },
            c => c,
        };
        if matches!(
            c,
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' | '#' | ' '
        ) {
            emit("\\")?;
        }
        emit(c.encode_utf8(&mut [0; 4]))?;
    }
    Ok(None)
}

/// The unquoted value at `at`, up to the next `separator`, written to `emit`
/// without its unescaped trailing whitespace; an escape pair is kept, and a
/// space or `#` inside it stands for itself. The separator's position, or
/// `None` when the value ends in an unterminated escape.
fn surface_unquoted_value(
    text: &str,
    mut at: usize,
    separator: impl Fn(u8) -> bool,
    refuse_zero: bool,
    emit: &mut impl FnMut(&str) -> Result<(), X509ChainError>,
) -> Result<Option<usize>, X509ChainError> {
    let bytes = text.as_bytes();
    let start = at;
    let mut end = at;
    while at < bytes.len() && !separator(bytes[at]) {
        if bytes[at] == b'\\' {
            if refuse_zero && bytes.get(at + 1..at + 3) == Some(b"00".as_slice()) {
                return Err(zero_escape());
            }
            at += 2;
            end = at.min(bytes.len());
            continue;
        }
        if !xml_whitespace(bytes[at]) {
            end = at + 1;
        }
        at += 1;
    }
    if at > bytes.len() {
        return Ok(None);
    }
    let mut chars = text[start..end].chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            emit("\\")?;
            if let Some(next) = chars.next() {
                emit(next.encode_utf8(&mut [0; 4]))?;
            }
            continue;
        }
        if matches!(c, '"' | '<' | '>' | ';') {
            emit("\\")?;
        }
        emit(c.encode_utf8(&mut [0; 4]))?;
    }
    Ok(Some(at))
}

/// The refusal of a hex escape of a zero octet in libxmlsec1's name syntax.
fn zero_escape() -> X509ChainError {
    X509ChainError::Processing(structured_pkix::Error::new(
        structured_pkix::ErrorCode::MalformedValue,
        "name.selector",
        0,
    ))
}

/// `text` in `syntax` as the RFC 4514 text the strict reader takes, or the
/// original when it does not read in that syntax.
fn surface_name_text<'a, W: Work>(
    text: &'a str,
    syntax: crate::policy::X509NameSyntax,
    execution: &W,
) -> Result<XmlNameText<'a>, X509ChainError> {
    let fail = |reason| {
        X509ChainError::Processing(structured_pkix::Error::resource(reason, "name.selector", 0))
    };
    if syntax == crate::policy::X509NameSyntax::Rfc4514 {
        return Ok(XmlNameText::Borrowed(text));
    }
    let work = (text.len() as u64)
        .checked_mul(8)
        .and_then(|work| work.checked_add(1))
        .ok_or_else(|| fail(MemoryError::WorkExceeded))?;
    execution.charge_work(work).map_err(fail)?;
    if !surface_name_pieces(text, syntax, |_| Ok(()))? {
        return Ok(XmlNameText::Borrowed(text));
    }
    let mut output = execution.memory().string();
    surface_name_pieces(text, syntax, |piece| {
        output.try_push_str(piece).map_err(fail)
    })?;
    Ok(XmlNameText::Rewritten(output))
}

fn xml_name_text<'a, W: Work>(
    text: &'a str,
    execution: &W,
) -> Result<XmlNameText<'a>, X509ChainError> {
    // XMLDSig 1.1 4.5.4.1 recommends RFC 4514, rather than requiring strict
    // lexical input. Preserve existing XML formatting tolerance here; the
    // shared codec remains strict and owns all DN value/equality semantics.
    // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#dname-encrules
    let fail = |reason| {
        X509ChainError::Processing(structured_pkix::Error::resource(reason, "name.selector", 0))
    };
    let work = (text.len() as u64)
        .checked_mul(12)
        .and_then(|work| work.checked_add(1))
        .ok_or_else(|| fail(MemoryError::WorkExceeded))?;
    execution.charge_work(work).map_err(fail)?;
    if !xml_name_pieces(text, |_| Ok(()))? {
        return Ok(XmlNameText::Borrowed(text));
    }
    let mut output = execution.memory().string();
    xml_name_pieces(text, |piece| output.try_push_str(piece).map_err(fail))?;
    Ok(XmlNameText::Rewritten(output))
}

impl CertificateSession {
    pub(crate) fn read_pool<'a>(
        &'a self,
        certificates: &'a [Vec<u8>],
    ) -> Result<OwnedVec<Certificate<'a>>, X509ChainError> {
        self.read_sources(certificates.iter().map(Vec::as_slice))
    }

    pub(crate) fn read_sources<'a>(
        &'a self,
        certificates: impl ExactSizeIterator<Item = &'a [u8]>,
    ) -> Result<OwnedVec<Certificate<'a>>, X509ChainError> {
        let mut pool = self.memory().vector();
        pool.try_reserve_exact(certificates.len())
            .map_err(|reason| {
                self.error(structured_pkix::Error::resource(
                    reason,
                    "certificate.pool",
                    0,
                ))
            })?;
        for encoded in certificates {
            pool.try_push(self.read(encoded)?).map_err(|reason| {
                self.error(structured_pkix::Error::resource(
                    reason,
                    "certificate.pool",
                    0,
                ))
            })?;
        }
        Ok(pool)
    }

    pub(crate) fn source_names_equal(
        &self,
        left: &structured_pkix::name::Name<'_>,
        right: &structured_pkix::name::Name<'_>,
    ) -> Result<bool, X509ChainError> {
        left.matches(right, self.memory())
            .map_err(|error| self.error(error))
    }

    /// The selector `text` names, read in `syntax`.
    pub(crate) fn selector(
        &self,
        text: &str,
        syntax: crate::policy::X509NameSyntax,
    ) -> Result<structured_pkix::name::Selector, X509ChainError> {
        self.selector_in(text, syntax, self.memory())
    }

    /// [`Self::selector`] with every step admitted by `query`: the XML text
    /// adaptation directly, the strict parse through a reader of no bytes
    /// opened under `query` and this session's X.509 work ceiling.
    pub(crate) fn selector_in<Q: Work>(
        &self,
        text: &str,
        syntax: crate::policy::X509NameSyntax,
        query: &Q,
    ) -> Result<structured_pkix::name::Selector, X509ChainError> {
        let normalize = |error| match error {
            X509ChainError::Processing(error) => self.error(error),
            error => error,
        };
        let surface = surface_name_text(text, syntax, query).map_err(normalize)?;
        let text = xml_name_text(surface.text(query.memory()).map_err(normalize)?, query)
            .map_err(normalize)?;
        let parent = query
            .read_source(&self.parser, &[], 0, Encoding::Der, 0)
            .map_err(|error| {
                self.error(structured_pkix::Error::new(
                    structured_pkix::ErrorCode::Encoding(error.code()),
                    "name.selector",
                    error.offset(),
                ))
            })?;
        structured_pkix::name::Selector::parse_in(
            text.text(query.memory()).map_err(normalize)?,
            &parent,
        )
        .map_err(|error| self.error(error))
    }

    #[cfg(test)]
    pub(crate) fn names_equal(&self, left: &str, right: &str) -> Result<bool, X509ChainError> {
        self.names_equal_in(left, right, crate::policy::X509NameSyntax::Rfc4514)
    }

    #[cfg(test)]
    pub(crate) fn names_equal_in(
        &self,
        left: &str,
        right: &str,
        syntax: crate::policy::X509NameSyntax,
    ) -> Result<bool, X509ChainError> {
        let left = self.selector(left, syntax)?;
        let right = self.selector(right, crate::policy::X509NameSyntax::Rfc4514)?;
        left.matches(&right, self.memory())
            .map_err(|error| self.error(error))
    }

    #[cfg(test)]
    fn read_name<'a>(
        &'a self,
        bytes: &'a [u8],
    ) -> Result<structured_pkix::name::Name<'a>, X509ChainError> {
        let mut reader = self.parser.read(bytes, 0).map_err(|error| {
            self.error(structured_pkix::Error::new(
                structured_pkix::ErrorCode::Encoding(error.code()),
                "name",
                error.offset(),
            ))
        })?;
        let element = reader
            .next_element()
            .map_err(|error| {
                self.error(structured_pkix::Error::new(
                    structured_pkix::ErrorCode::Encoding(error.code()),
                    "name",
                    error.offset(),
                ))
            })?
            .expect("test Name element");
        structured_pkix::name::read(&reader, &element, "name").map_err(|error| self.error(error))
    }
}

#[cfg(test)]
pub(crate) fn test_utc_facts() -> structured_pkix::temporal::LeapTable<'static> {
    // Synthetic caller evidence for test labels; never used by a runtime default.
    structured_pkix::temporal::LeapTable::new(-2_208_988_800, 4_102_444_800, &[])
        .expect("test UTC coverage")
}

/// Consume only original sources and the already authenticated leaf-first path.
pub(crate) fn verify_crls<'a>(
    path: &[&'a Certificate<'a>],
    evidence: &CrlEvidence<'a>,
    options: &super::x509::X509ChainOptions<'_>,
    provider: &dyn crate::provider::CryptoProvider,
    session: &'a CertificateSession,
) -> Result<(), X509ChainError> {
    let &CrlEvidence {
        embedded,
        additional,
        ..
    } = evidence;
    if !CrlEvidence::applies(embedded, additional, options) {
        return Ok(());
    }
    let Some(&anchor) = path.last() else {
        return Ok(());
    };
    let crls = read_crl_pool(embedded, additional, session)?;
    let verifier = ProviderVerifier {
        provider,
        allowed: options.certificate_signature_algorithms,
        edges: Some(session.edges()),
    };
    match check_path_revocation(
        path,
        &CrlAuthority {
            evidence,
            crls: &crls,
            anchor,
            options,
            verifier: &verifier,
            session,
            vouched: None,
        },
    )? {
        RevocationStanding::Clear => Ok(()),
        RevocationStanding::Disputed(index) => Err(X509ChainError::InvalidCrl(index)),
    }
}

/// What the supplied lists say about a path none of whose certificates they
/// conclusively revoke.
enum RevocationStanding {
    Clear,
    /// The lists of one signer, the first of them at this index, do not clear a
    /// certificate of the path, and whether the signer is itself revoked cannot
    /// be told.
    Disputed(usize),
}

/// Whether the supplied lists revoke a certificate of the authenticated
/// leaf-first `path`, which ends in the anchor of `authority`.
fn check_path_revocation<'a>(
    path: &[&'a Certificate<'a>],
    authority: &CrlAuthority<'_, 'a>,
) -> Result<RevocationStanding, X509ChainError> {
    use structured_pkix::path::EffectiveKey;

    let session = authority.session;
    let mut issuer_key = EffectiveKey::standing(authority.anchor.tbs().public_key());
    // The first certificate whose standing the lists leave open. The check goes
    // on below it: a certificate it issued and revoked is void whether or not
    // the issuer itself is revoked, so that revocation is conclusive.
    let mut unsettled = None;
    // RFC 5280 §6.1.4: project effective parameters once from the validated
    // anchor toward its subjects. Original SPKI/TBS bytes are never rewritten.
    // https://www.rfc-editor.org/rfc/rfc5280#section-6.1.4
    for position in (0..path.len() - 1).rev() {
        match check_certificate_revocation(path, position, issuer_key, authority) {
            Ok(RevocationStanding::Clear) => {}
            Err(error @ X509ChainError::Revoked(_)) => return Err(error),
            Err(error) if error.is_execution_failure() => return Err(error),
            open => {
                unsettled.get_or_insert(open);
            }
        }
        issuer_key = issuer_key
            .subject(path[position], session.memory())
            .map_err(|error| session.error(error))?;
    }
    unsettled.unwrap_or(Ok(RevocationStanding::Clear))
}

/// What the supplied lists say about the certificate at `position` of `path`,
/// whose issuer has the working key `issuer_key`.
fn check_certificate_revocation<'a>(
    path: &[&'a Certificate<'a>],
    position: usize,
    issuer_key: structured_pkix::path::EffectiveKey<'a>,
    authority: &CrlAuthority<'_, 'a>,
) -> Result<RevocationStanding, X509ChainError> {
    let &CrlAuthority {
        crls,
        options,
        session,
        ..
    } = authority;
    let target = path[position];
    let lists = authenticated_crls(crls, path[position + 1], issuer_key, position, authority)?;
    // An issuing certificate under the chain model answers for the
    // issuance of the certificate below it.
    let issuance = match (options.validity_model, position.checked_sub(1)) {
        (crate::policy::CertificateValidityModel::Chain, Some(below)) => {
            Some(issuer_time(path[below], options, session)?)
        }
        _ => None,
    };
    let context = CrlContext {
        utc: options.utc_facts.as_ref(),
        now: options.verification_time.into(),
        position,
        issued: issuance,
    };
    let none = structured_pkix::crl::Reasons::NONE;
    let settled = evaluate_lists(&lists, None, none, target, context, session)?;
    // Each signer in dispute is either valid, and its lists count beside the
    // settled ones, or revoked, and they do not. The settled lists alone accept
    // the certificate, so it stands if it does with the signer's lists as well.
    // Signers in dispute are never taken together: not all of them are valid.
    for (index, list) in lists.iter().enumerate() {
        if list.disputed_group != Some(index) {
            continue;
        }
        match evaluate_lists(&lists, Some(index), settled, target, context, session) {
            Ok(_) => {}
            Err(error @ X509ChainError::MissingUtcFacts) => return Err(error),
            Err(error) if error.is_execution_failure() => return Err(error),
            Err(_) => return Ok(RevocationStanding::Disputed(list.index)),
        }
    }
    Ok(RevocationStanding::Clear)
}

/// The reasons for which the lists of one `group` (see
/// [`AuthenticatedCrl::disputed_group`]) establish that `target` is not
/// revoked, beside those already `covered`. A revocation, an unusable list and
/// incomplete coverage are errors.
fn evaluate_lists<'a>(
    lists: &[AuthenticatedCrl<'_, 'a>],
    group: Option<usize>,
    covered: structured_pkix::crl::Reasons,
    target: &'a Certificate<'a>,
    context: CrlContext<'_>,
    session: &CertificateSession,
) -> Result<structured_pkix::crl::Reasons, X509ChainError> {
    let mut reasons = covered;
    let members = || lists.iter().filter(|list| list.disputed_group == group);
    for list in members().filter(|list| !list.delta) {
        let evaluation = CrlEvaluation {
            context,
            index: list.index,
        };
        let covered = match newest_delta(list, lists, session)? {
            Some((delta, pair)) => delta_reasons(pair, target, delta, evaluation, session)?,
            None => crl_reasons(&list.proof, target, evaluation, session)?,
        };
        let Some(covered) = covered else {
            continue;
        };
        // RFC 5280 §6.3.3(d),(l): partial-list absence cannot establish
        // non-revocation. All contributors share this authenticated path,
        // target and operation time by construction; no new evidence pool.
        // https://www.rfc-editor.org/rfc/rfc5280#section-6.3.3
        reasons = reasons.union(covered);
    }
    for list in members().filter(|list| list.delta && !list.bound.get()) {
        // A delta alone lists changes, not status (RFC 5280 §5.2.4), and it
        // may carry a revocation, so an applicable unbound one fails closed.
        let scope = list
            .proof
            .scope(target, session.memory())
            .map_err(|error| session.error(error))?;
        if matches!(scope, structured_pkix::crl::ScopeOutcome::Applicable(_)) {
            return Err(X509ChainError::InvalidCrl(list.index));
        }
    }
    // The existing policy validates supplied applicable lists, rather than
    // requiring callers to provide a list for every path certificate.
    if !reasons.is_empty() && !reasons.is_complete() {
        return Err(X509ChainError::IncompleteCrlCoverage(context.position));
    }
    Ok(reasons)
}

/// One supplied list authenticated by the selected issuer key.
struct AuthenticatedCrl<'r, 'a> {
    /// Original embedded/inventory source index.
    index: usize,
    proof: structured_pkix::crl::Authenticated<'r, 'a>,
    /// See [`CrlProof::disputed`].
    disputed: Option<&'a Certificate<'a>>,
    /// For a disputed list, the place in the pool of the first list signed with
    /// the same key: the lists of one signer stand or fall together.
    disputed_group: Option<usize>,
    delta: bool,
    /// A delta bound to some complete list of this issuer.
    bound: Cell<bool>,
}

/// The supplied lists of `issuer` that its key, or another certified key of the
/// same issuer, authenticates. A same-name list of an unknown key is skipped; a
/// list naming this key must verify.
fn authenticated_crls<'r, 'a>(
    crls: &'r [structured_pkix::crl::CertificateList<'a>],
    issuer: &'a Certificate<'a>,
    issuer_key: structured_pkix::path::EffectiveKey<'a>,
    position: usize,
    authority: &CrlAuthority<'_, 'a>,
) -> Result<OwnedVec<AuthenticatedCrl<'r, 'a>>, X509ChainError> {
    let session = authority.session;
    let execution = session.memory();
    let mut lists = execution.vector::<AuthenticatedCrl<'r, 'a>>();
    for (index, crl) in crls.iter().enumerate() {
        if !crl
            .tbs()
            .issuer()
            .matches(issuer.tbs().subject(), execution)
            .map_err(|error| session.error(error))?
        {
            continue;
        }
        let Some(CrlProof {
            list: proof,
            disputed,
        }) = authority.authenticate((index, crl), issuer, issuer_key, position)?
        else {
            continue;
        };
        validate_crl_serials(crl, session)?;
        let delta = crl
            .tbs()
            .extensions()
            .get(structured_pkix::oid::DELTA_CRL_INDICATOR, execution)
            .map_err(|error| session.error(error))?
            .is_some();
        let mut disputed_group = None;
        if let Some(signer) = disputed {
            let mut first = lists.len();
            for (place, list) in lists.iter().enumerate() {
                if let Some(earlier) = list.disputed
                    && authority.same_key(earlier, signer)?
                {
                    first = place;
                    break;
                }
            }
            disputed_group = Some(first);
        }
        lists
            .try_push(AuthenticatedCrl {
                index,
                proof,
                disputed,
                disputed_group,
                delta,
                bound: Cell::new(false),
            })
            .map_err(|reason| {
                session.error(structured_pkix::Error::resource(
                    reason,
                    "certificateList.pool",
                    crl.span().start,
                ))
            })?;
    }
    Ok(lists.into_owned())
}

/// The newest delta bound to `base`, with its source index. Deltas accumulate
/// from their base, so an older one is superseded and takes no part.
fn newest_delta<'b, 'r, 'a>(
    base: &'b AuthenticatedCrl<'r, 'a>,
    lists: &'b [AuthenticatedCrl<'r, 'a>],
    session: &CertificateSession,
) -> Result<Option<(usize, structured_pkix::crl::BoundDelta<'b, 'r, 'a>)>, X509ChainError> {
    use structured_pkix::crl::DeltaBinding;
    let mut newest: Option<(usize, structured_pkix::crl::BoundDelta<'b, 'r, 'a>)> = None;
    for candidate in lists
        .iter()
        .filter(|list| list.disputed_group == base.disputed_group && list.delta)
    {
        let binding = base
            .proof
            .bind_delta(&candidate.proof, session.memory())
            .map_err(|error| session.error(error))?;
        let DeltaBinding::Bound(pair) = binding else {
            continue;
        };
        candidate.bound.set(true);
        // Numbers are compared only when a second bound delta exists.
        // RFC 5280 §5.2.3: the larger CRL number is the newer list. Equal numbers
        // keep the delta already selected.
        // <https://www.rfc-editor.org/rfc/rfc5280#section-5.2.3>
        let newer = match newest {
            None => true,
            Some((_, current)) => pair
                .compare_delta_number(current, session.memory())
                .map_err(|error| session.error(error))?
                .is_gt(),
        };
        if newer {
            newest = Some((candidate.index, pair));
        }
    }
    Ok(newest)
}

/// How a CRL's authority key identifier relates to a candidate issuer.
enum KeyIdentifierMatch {
    /// Both carry key identifiers and they are equal.
    Identified,
    /// Either side lacks a key identifier.
    Unidentified,
    /// Both carry key identifiers and they differ.
    Mismatch,
}

fn crl_key_identifier_match(
    crl: &structured_pkix::crl::CertificateList<'_>,
    issuer: &Certificate<'_>,
    session: &CertificateSession,
) -> Result<KeyIdentifierMatch, X509ChainError> {
    let execution = session.memory();
    let authority = crl
        .tbs()
        .extensions()
        .authority_key_identifier(execution)
        .map_err(|error| session.error(error))?;
    let subject = issuer
        .tbs()
        .extensions()
        .subject_key_identifier(execution)
        .map_err(|error| session.error(error))?;
    let Some((authority, subject)) = authority
        .as_ref()
        .and_then(structured_pkix::identifier::AuthorityKeyIdentifier::key_id)
        .zip(subject.map(structured_pkix::identifier::SubjectKeyIdentifier::as_bytes))
    else {
        return Ok(KeyIdentifierMatch::Unidentified);
    };
    execution
        .charge_work(authority.len().max(subject.len()) as u64 + 1)
        .map_err(|reason| {
            session.error(structured_pkix::Error::resource(
                reason,
                "certificateList.authorityKeyIdentifier",
                crl.span().start,
            ))
        })?;
    Ok(if authority == subject {
        KeyIdentifierMatch::Identified
    } else {
        KeyIdentifierMatch::Mismatch
    })
}

/// The operation facts the CRLs about one certificate are evaluated under.
#[derive(Clone, Copy)]
struct CrlContext<'u> {
    utc: Option<&'u structured_pkix::temporal::LeapTable<'u>>,
    now: structured_pkix::temporal::Reading,
    position: usize,
    /// Under the chain model, when the issuer these lists speak for issued its
    /// subordinate in the path.
    issued: Option<crate::policy::Instant>,
}

/// The evaluation of the authenticated CRL at `index`.
#[derive(Clone, Copy)]
struct CrlEvaluation<'u> {
    context: CrlContext<'u>,
    index: usize,
}

/// The caller's UTC history, a fact and no implicit clock/table default: `None`
/// when the list does not apply anyway, so that absence costs nothing.
fn required_utc<'u, 'a>(
    proof: &structured_pkix::crl::Authenticated<'_, 'a>,
    target: &'a Certificate<'a>,
    evaluation: CrlEvaluation<'u>,
    session: &CertificateSession,
) -> Result<Option<&'u structured_pkix::temporal::LeapTable<'u>>, X509ChainError> {
    use structured_pkix::crl::ScopeOutcome;
    if evaluation.context.utc.is_some() {
        return Ok(evaluation.context.utc);
    }
    match proof
        .scope(target, session.memory())
        .map_err(|error| session.error(error))?
    {
        ScopeOutcome::NotApplicable(_) => Ok(None),
        ScopeOutcome::Applicable(_) => Err(X509ChainError::MissingUtcFacts),
    }
}

/// Reason coverage an authenticated complete CRL contributes for `target`, or
/// `None` when it does not apply. Revocation and unusable lists are errors.
fn crl_reasons<'a>(
    proof: &structured_pkix::crl::Authenticated<'_, 'a>,
    target: &'a Certificate<'a>,
    evaluation: CrlEvaluation<'_>,
    session: &CertificateSession,
) -> Result<Option<structured_pkix::crl::Reasons>, X509ChainError> {
    use structured_pkix::crl::{CompleteEvidence, Evaluation, SourceOrigin};
    let execution = session.memory();
    let Some(utc) = required_utc(proof, target, evaluation, session)? else {
        return Ok(None);
    };
    let evidence = proof
        .evaluate(
            target,
            &Evaluation {
                now: evaluation.context.now,
                utc,
                execution,
                origin: SourceOrigin::Cached,
            },
        )
        .map_err(|error| session.error(error))?;
    let facts = match evidence {
        CompleteEvidence::Facts(facts) => facts,
        CompleteEvidence::NotApplicable(_) => return Ok(None),
        CompleteEvidence::DeltaNeedsBase => {
            return Err(X509ChainError::InvalidCrl(evaluation.index));
        }
    };
    validate_complete_crl(facts, evaluation, utc, session)?;
    execution.charge_work(1).map_err(|reason| {
        session.error(structured_pkix::Error::resource(
            reason,
            "certificateList.reasons",
            proof.crl().span().start,
        ))
    })?;
    Ok(Some(facts.reasons()))
}

/// Reason coverage a bound complete-plus-delta pair contributes for `target`,
/// or `None` when it does not apply. `evaluation.index` names the complete list
/// and `delta` the updating one.
fn delta_reasons<'a>(
    pair: structured_pkix::crl::BoundDelta<'_, '_, 'a>,
    target: &'a Certificate<'a>,
    delta: usize,
    evaluation: CrlEvaluation<'_>,
    session: &CertificateSession,
) -> Result<Option<structured_pkix::crl::Reasons>, X509ChainError> {
    use structured_pkix::crl::{DeltaEvidence, Evaluation, ScopeOutcome, SourceOrigin};
    let execution = session.memory();
    let Some(utc) = required_utc(pair.base(), target, evaluation, session)? else {
        return Ok(None);
    };
    let evidence = pair
        .evaluate(
            target,
            &Evaluation {
                now: evaluation.context.now,
                utc,
                execution,
                origin: SourceOrigin::Cached,
            },
        )
        .map_err(|error| session.error(error))?;
    let facts = match evidence {
        DeltaEvidence::Facts(facts) => facts,
        DeltaEvidence::NotApplicable(_) => return Ok(None),
    };
    validate_delta_window(&facts, delta, evaluation.index)?;
    validate_delta_entry(&facts, delta, utc, evaluation, session)?;
    if let Some(absence) = facts.absence() {
        return Ok(Some(absence.reasons()));
    }
    // The facts expose reasons only through absence, which a not yet effective
    // entry does not establish; the pair shares the base's scope.
    match pair
        .base()
        .scope(target, execution)
        .map_err(|error| session.error(error))?
    {
        ScopeOutcome::Applicable(reasons) => Ok(Some(reasons)),
        ScopeOutcome::NotApplicable(_) => Ok(None),
    }
}

/// RFC 5280 §5.2.4: the delta's window governs the combined list. An expired
/// complete list stays usable under it, one not yet valid does not.
/// <https://www.rfc-editor.org/rfc/rfc5280#section-5.2.4>
fn validate_delta_window(
    facts: &structured_pkix::crl::DeltaFacts<'_, '_, '_>,
    delta: usize,
    base: usize,
) -> Result<(), X509ChainError> {
    use structured_pkix::crl::Freshness;
    match facts.delta_freshness() {
        Freshness::Current | Freshness::AtNextUpdate => (),
        Freshness::Uncertain(reason) => {
            return Err(X509ChainError::CrlTimeUncertain {
                index: delta,
                reason,
            });
        }
        _ => return Err(X509ChainError::InvalidCrl(delta)),
    }
    match facts.base_freshness() {
        Freshness::Uncertain(reason) => Err(X509ChainError::CrlTimeUncertain {
            index: base,
            reason,
        }),
        Freshness::NotYetCurrent | Freshness::InvalidUpdateOrder => {
            Err(X509ChainError::InvalidCrl(base))
        }
        _ => Ok(()),
    }
}

fn validate_delta_entry(
    facts: &structured_pkix::crl::DeltaFacts<'_, '_, '_>,
    delta: usize,
    utc: &structured_pkix::temporal::LeapTable<'_>,
    evaluation: CrlEvaluation<'_>,
    session: &CertificateSession,
) -> Result<(), X509ChainError> {
    use structured_pkix::crl::{CombinedEntry, EntryOrigin};
    let source = |origin| match origin {
        EntryOrigin::Complete => evaluation.index,
        EntryOrigin::Delta => delta,
    };
    match *facts.entry() {
        CombinedEntry::Absent | CombinedEntry::Removed { .. } => Ok(()),
        CombinedEntry::Revoked { origin, entry, .. } => revocation_in_effect(
            entry,
            source(origin),
            RevocationCheck {
                now: evaluation.context.now,
                utc,
                position: evaluation.context.position,
                issued: evaluation.context.issued,
            },
            session,
        ),
        CombinedEntry::Conflict { origin, .. } | CombinedEntry::Unsupported { origin, .. } => {
            Err(X509ChainError::InvalidCrl(source(origin)))
        }
    }
}

/// The instant and path member a found revocation entry is checked against.
#[derive(Clone, Copy)]
struct RevocationCheck<'u> {
    now: structured_pkix::temporal::Reading,
    utc: &'u structured_pkix::temporal::LeapTable<'u>,
    position: usize,
    /// Under the chain model, when this issuer issued its subordinate.
    issued: Option<crate::policy::Instant>,
}

/// An entry revokes from its date on; a later date is not yet in effect.
fn revocation_in_effect(
    entry: &structured_pkix::crl::RevokedCertificate<'_>,
    index: usize,
    check: RevocationCheck<'_>,
    session: &CertificateSession,
) -> Result<(), X509ChainError> {
    use structured_pkix::path::IssuanceEffect;
    use structured_pkix::time::Relation;
    match entry
        .time_relation(check.now, check.utc, session.memory())
        .map_err(|error| session.error(error))?
    {
        Relation::Before | Relation::At => {}
        Relation::After => return Ok(()),
        Relation::Uncertain(reason) => {
            return Err(X509ChainError::CrlTimeUncertain { index, reason });
        }
    }
    // Under the chain model an issuer revoked after it issued its subordinate
    // may still have issued it validly; whether this revocation leaves the
    // issuance intact (its reason and dates) is the shared PKIX decision.
    let Some(issued) = check.issued else {
        return Err(X509ChainError::Revoked(check.position));
    };
    match entry
        .chain_issuance_effect(issued.into(), check.utc, session.memory())
        .map_err(|error| session.error(error))?
    {
        IssuanceEffect::Preserved => Ok(()),
        IssuanceEffect::NoException => Err(X509ChainError::Revoked(check.position)),
        IssuanceEffect::Uncertain(reason) => {
            Err(X509ChainError::CrlTimeUncertain { index, reason })
        }
    }
}

fn read_crl_pool<'a>(
    embedded: &'a [Vec<u8>],
    additional: &'a [Vec<u8>],
    session: &'a CertificateSession,
) -> Result<OwnedVec<structured_pkix::crl::CertificateList<'a>>, X509ChainError> {
    let mut crls = session.memory().vector();
    let resource_error = |reason| {
        session.error(structured_pkix::Error::resource(
            reason,
            "certificateList.pool",
            0,
        ))
    };
    let count = embedded
        .len()
        .checked_add(additional.len())
        .ok_or_else(|| resource_error(MemoryError::CapacityOverflow))?;
    crls.try_reserve_exact(count).map_err(resource_error)?;
    for bytes in embedded.iter().chain(additional) {
        let crl = session.read_crl(bytes)?;
        crls.try_push(crl).map_err(resource_error)?;
    }
    Ok(crls)
}

fn validate_complete_crl(
    facts: structured_pkix::crl::CompleteFacts<'_, '_, '_>,
    evaluation: CrlEvaluation<'_>,
    utc: &structured_pkix::temporal::LeapTable<'_>,
    session: &CertificateSession,
) -> Result<(), X509ChainError> {
    use structured_pkix::crl::{EntryLookup, Freshness};
    let index = evaluation.index;
    match facts.freshness() {
        Freshness::Current | Freshness::AtNextUpdate => (),
        Freshness::Uncertain(reason) => {
            return Err(X509ChainError::CrlTimeUncertain { index, reason });
        }
        _ => return Err(X509ChainError::InvalidCrl(index)),
    }
    match facts.entry() {
        EntryLookup::Absent => (),
        EntryLookup::Found(entry) => {
            revocation_in_effect(
                entry,
                index,
                RevocationCheck {
                    now: evaluation.context.now,
                    utc,
                    position: evaluation.context.position,
                    issued: evaluation.context.issued,
                },
                session,
            )?;
        }
        EntryLookup::Conflict { .. } | EntryLookup::Unsupported { .. } => {
            return Err(X509ChainError::InvalidCrl(index));
        }
    }
    Ok(())
}

fn validate_crl_serials(
    crl: &structured_pkix::crl::CertificateList<'_>,
    session: &CertificateSession,
) -> Result<(), X509ChainError> {
    // Preserve the consumer's conforming-positive serial profile while the
    // shared mechanism exposes arbitrary-width signed INTEGER facts.
    for entry in crl.tbs().revoked_certificates() {
        let bytes = entry.serial().as_bytes();
        session
            .memory()
            .charge_work(bytes.len() as u64 + 1)
            .map_err(|reason| {
                session.error(structured_pkix::Error::resource(
                    reason,
                    "certificateList.serial",
                    entry.span().start,
                ))
            })?;
        super::x509::validate_positive_serial_bytes(bytes, "CRL revoked certificate serial")?;
    }
    Ok(())
}

/// Shared path-processor bounds for a maximum path length that includes the
/// anchor; RFC 5280 §6.1 counts only the certificates below it.
pub(crate) fn path_bounds(max_chain_depth: usize) -> structured_pkix::path::ValidationBounds {
    structured_pkix::path::ValidationBounds {
        depth: max_chain_depth.saturating_sub(1),
        // The operation account owns the work/storage ceilings. These
        // mechanism limits must not divide or reset that shared budget.
        work: u64::MAX,
        policies: usize::MAX,
    }
}

/// The shared path processor's rules for `model`; the signing certificate is
/// always held to the validation time.
pub(crate) fn path_validity(
    model: crate::policy::CertificateValidityModel,
) -> structured_pkix::path::ValidityPolicy {
    use crate::policy::CertificateValidityModel;
    use structured_pkix::path::{TargetValidity, ValidityModel, ValidityPolicy};
    ValidityPolicy {
        model: match model {
            CertificateValidityModel::Shell => ValidityModel::Shell,
            CertificateValidityModel::Chain => ValidityModel::Chain,
        },
        target: TargetValidity::Required,
    }
}

/// When the issuer of `subordinate` must have been valid and unrevoked: the
/// validation time under the shell model, the subordinate's issuance under the
/// chain model (Common PKI v2.0 Part 9 section 6, as ETSI EN 319 102-1 V1.4.1
/// 5.2.6.4 step 4 invokes it).
pub(crate) fn issuer_time(
    subordinate: &Certificate<'_>,
    options: &super::x509::X509ChainOptions<'_>,
    session: &CertificateSession,
) -> Result<crate::policy::Instant, X509ChainError> {
    match options.validity_model {
        crate::policy::CertificateValidityModel::Shell => Ok(options.verification_time),
        crate::policy::CertificateValidityModel::Chain => {
            structured_pkix::path::issuance_time(subordinate, session.memory())
                .map(structured_pkix::Time::instant)
                .map_err(|error| session.error(error))
        }
    }
}

pub(crate) fn validate_supplied_path<'a>(
    chain: &[&'a Certificate<'a>],
    anchor: &'a Certificate<'a>,
    options: &super::x509::X509ChainOptions<'_>,
    provider: &dyn crate::provider::CryptoProvider,
    session: &CertificateSession,
) -> Result<structured_pkix::path::ValidationFacts<'a>, X509ChainError> {
    use structured_pkix::path::{
        Anchor, BuildError, Interval, Policy, Validation, ValidationContext,
    };
    let verifier = CertificatePathVerifier {
        // Discovery verified these edges in the same session: validation
        // reuses its answers and still applies the key policy to each.
        signatures: ProviderVerifier {
            provider,
            allowed: options.certificate_signature_algorithms,
            edges: Some(session.edges()),
        },
        chain,
        anchor,
        rsa_keys: options.rsa_keys,
        dsa_keys: options.dsa_keys,
        certificates: session.share(),
    };
    let context = ValidationContext {
        execution: session.memory(),
        interval: Interval::at_instant(options.verification_time),
        policy: Policy::default(),
        bounds: path_bounds(options.max_chain_depth),
        verifier: &verifier,
        watch: &(),
        recognizer: &(),
    };
    let result = structured_pkix::path::validate_with_validity(
        chain,
        Anchor::from_certificate(anchor),
        &context,
        path_validity(options.validity_model),
    )
    .map_err(|error| match error {
        BuildError::Processing(error)
        | BuildError::Verification(X509ChainError::Processing(error)) => session.error(error),
        BuildError::Verification(error) => error,
        BuildError::Recognition(never) => match never {},
    })?;
    match result {
        Validation::Accepted(facts) => Ok(facts),
        Validation::Incomplete(reason) => Err(X509ChainError::PathIncomplete(reason)),
        Validation::Rejected(rejection) => Err(path_rejection(&rejection, chain.len(), session)?),
    }
}

/// The chain error for a shared path-processor rejection; the anchor sits
/// at position `chain_len`.
fn path_rejection(
    rejection: &structured_pkix::path::Rejection<'_>,
    chain_len: usize,
    session: &CertificateSession,
) -> Result<X509ChainError, X509ChainError> {
    use structured_pkix::path::{ConstraintSource, RejectionReason};
    let position = |source| match source {
        ConstraintSource::Anchor => chain_len,
        ConstraintSource::Certificate(position) => position,
    };
    let Some(at) = rejection.at.map(position) else {
        // A whole-input rejection has no certificate position.
        return Ok(X509ChainError::UntrustedRoot);
    };
    Ok(match rejection.reason {
        RejectionReason::EmptyPath | RejectionReason::AnchorIncluded => {
            X509ChainError::UntrustedRoot
        }
        RejectionReason::Validity => X509ChainError::CertificateNotValid(at),
        RejectionReason::NotAuthority | RejectionReason::EmptyAuthorityName => {
            X509ChainError::IssuerNotCa(at)
        }
        RejectionReason::KeyCertSign => X509ChainError::InvalidKeyUsage {
            position: at,
            required: "keyCertSign",
        },
        RejectionReason::PathLength { source, limit } => X509ChainError::PathLengthExceeded {
            position: position(source),
            limit,
        },
        RejectionReason::NameConstraints { source, .. } => {
            X509ChainError::NameConstraintViolation {
                position: at,
                constraining_position: position(source),
            }
        }
        RejectionReason::NameConstraintsOnNonAuthority => {
            X509ChainError::InvalidNameConstraints { position: at }
        }
        RejectionReason::CriticalExtension(oid) => X509ChainError::UnsupportedCriticalExtension {
            position: at,
            oid: critical_extension_text(oid, session)?,
        },
        RejectionReason::MalformedExtension { extension, .. }
            if extension == structured_pkix::oid::NAME_CONSTRAINTS =>
        {
            X509ChainError::InvalidNameConstraints { position: at }
        }
        RejectionReason::MalformedExtension {
            code,
            field,
            offset,
            ..
        } => X509ChainError::Processing(structured_pkix::Error::new(code, field, offset)),
        RejectionReason::Policies => X509ChainError::CertificatePolicies,
        RejectionReason::Issuer | RejectionReason::Signature => {
            X509ChainError::InvalidSignature(at)
        }
        RejectionReason::UnsupportedSignature => X509ChainError::UnsupportedSignature(at),
        RejectionReason::DuplicateCertificate { .. } => X509ChainError::InvalidDer {
            kind: "certificate path",
            message: "repeated certificate".into(),
        },
        _ => X509ChainError::InvalidDer {
            kind: "certificate path",
            message: "unhandled static path rejection".into(),
        },
    })
}

fn critical_extension_text(
    oid: structured_asn1::Oid<'_>,
    session: &CertificateSession,
) -> Result<String, X509ChainError> {
    let resource_error = |reason| {
        X509ChainError::Processing(structured_pkix::Error::resource(
            reason,
            "certificate.extensions",
            0,
        ))
    };
    let text = oid.text(session.memory()).map_err(resource_error)?;
    Ok(text
        .as_str(session.memory())
        .map_err(resource_error)?
        .to_owned())
}

/// `id-dsa`, 1.2.840.10040.4.1 (RFC 3279 section 2.3.2), as content octets.
pub(crate) const ID_DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
/// id-X25519 and id-X448 (RFC 8410 section 3).
const ID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];
const ID_X448: &[u8] = &[0x2b, 0x65, 0x6f];

fn materialize_effective_spki<W: Work>(
    key: structured_pkix::path::EffectiveKey<'_>,
    execution: &W,
) -> Result<OwnedVec<u8>, X509ChainError> {
    use structured_pkix::key::effective::{EffectiveSpki, VisitError};

    // RFC 3279 2.3.2: inheritance cannot repair written DSA NULL. Framing
    // proves no algorithm-specific validity, so inspect the original key first.
    // https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
    let own = key.key().algorithm();
    let effective = EffectiveSpki::read(key, execution).map_err(X509ChainError::Processing)?;
    let source = effective.execution_in(execution);
    if own.has_null_parameter() {
        source
            .charge_work(own.algorithm().as_bytes().len() as u64)
            .map_err(|reason| {
                X509ChainError::Processing(structured_pkix::Error::resource(
                    reason,
                    "issuer.public_key",
                    own.offset(),
                ))
            })?;
        if own.algorithm().as_bytes() == ID_DSA {
            structured_pkix::key::dsa::read(key, execution).map_err(X509ChainError::Processing)?;
        }
    }

    let resource = |reason| {
        X509ChainError::Processing(structured_pkix::Error::resource(
            reason,
            "issuer.public_key",
            own.offset(),
        ))
    };
    let length = usize::try_from(effective.encoded_len())
        .map_err(|_| resource(MemoryError::CapacityOverflow))?;
    let mut bytes = source.vector();
    bytes.try_reserve_exact(length).map_err(resource)?;
    let mut output = Some(bytes.into_owned());
    effective
        .visit(execution, |_, chunk, work| {
            // Transfer the same allocation into each part's original/current
            // execution. OwnedVec pays for the copy once, without losing the
            // independent inherited-parameter source ceiling or reallocating.
            let mut bytes = output
                .take()
                .expect("previous part completed")
                .with_execution(work)
                .expect("EffectiveSpki parts use the current allocation account");
            bytes.try_extend_from_slice(chunk)?;
            output = Some(bytes.into_owned());
            Ok::<_, MemoryError>(())
        })
        .map_err(|error| match error {
            VisitError::Processing { source, .. } => X509ChainError::Processing(source),
            VisitError::Callback {
                context, source, ..
            } => X509ChainError::Processing(structured_pkix::Error::resource(
                source,
                "issuer.public_key",
                context.start,
            )),
        })?;
    Ok(output.expect("all parts completed"))
}

pub(crate) fn with_effective_spki<T, W: Work>(
    key: structured_pkix::path::EffectiveKey<'_>,
    execution: &W,
    verify: impl FnOnce(&[u8]) -> Result<T, X509ChainError>,
) -> Result<T, X509ChainError> {
    let original = key.key();
    if key.parameters().is_none() || !original.algorithm().has_no_parameters() {
        return verify(original.as_bytes());
    }
    let effective = materialize_effective_spki(key, execution)?;
    verify(&effective)
}

/// An authenticated path may supply parameters absent from the target SPKI.
/// Retaining the owned projection also retains its execution-account charge.
#[derive(Debug)]
pub(crate) struct ValidatedX509Key {
    pub(crate) effective_spki: Option<OwnedVec<u8>>,
}

pub(crate) fn effective_target_spki(
    key: structured_pkix::path::EffectiveKey<'_>,
    execution: &Memory,
) -> Result<ValidatedX509Key, X509ChainError> {
    let original = key.key();
    if !original.algorithm().has_no_parameters() {
        return Ok(ValidatedX509Key {
            effective_spki: None,
        });
    }
    match key.parameters() {
        Some(_) => materialize_effective_spki(key, execution).map(|spki| ValidatedX509Key {
            effective_spki: Some(spki),
        }),
        None => Ok(ValidatedX509Key {
            effective_spki: None,
        }),
    }
}

/// Certificate signatures use the same selected engine and permissions as CRLs.
#[derive(Clone, Copy)]
pub struct ProviderVerifier<'a> {
    pub(crate) provider: &'a dyn crate::provider::CryptoProvider,
    pub(crate) allowed: Option<&'a crate::policy::CertificateSignatureAlgorithms>,
    /// The operation's provider answers, shared by path discovery and path
    /// validation; `None` verifies every edge afresh.
    pub(crate) edges: Option<&'a VerifiedEdges>,
}

/// One signature the provider already answered in this operation.
struct VerifiedEdge {
    /// Address of the provider that answered, as an identity.
    provider: usize,
    algorithm: crate::provider::X509SignatureAlgorithm,
    signed: OwnedVec<u8>,
    signature: OwnedVec<u8>,
    spki: OwnedVec<u8>,
    valid: bool,
}

/// Provider answers for certificate and CRL signatures already verified in one
/// operation. Path discovery and RFC 5280 section 6.1 validation check the
/// same edges; a repeated edge reuses the provider's answer instead of a second
/// public-key operation. An answer is reused only for the same provider,
/// algorithm, signed bytes, signature bytes and effective issuer SPKI, compared
/// by content. Permission, capability and key-policy checks run on every use,
/// and failures are never kept.
pub(crate) struct VerifiedEdges {
    memory: Memory,
    edges: core::cell::RefCell<OwnedVec<VerifiedEdge>>,
}

impl core::fmt::Debug for VerifiedEdges {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("VerifiedEdges")
            .field(
                "edges",
                &self.edges.try_borrow().map_or(0, |edges| edges.len()),
            )
            .finish_non_exhaustive()
    }
}

impl VerifiedEdges {
    fn new(memory: Memory) -> Self {
        let edges = core::cell::RefCell::new(memory.vector().into_owned());
        Self { memory, edges }
    }

    /// Drops every kept answer, when the provider that gave them may no
    /// longer be the one in use.
    pub(crate) fn forget(&self) {
        if let Ok(mut edges) = self.edges.try_borrow_mut() {
            edges.clear();
        }
    }

    /// The kept answer for this exact signature, after charging the
    /// comparisons it costs.
    fn lookup(
        &self,
        provider: usize,
        algorithm: crate::provider::X509SignatureAlgorithm,
        signed: &[u8],
        signature: &[u8],
        spki: &[u8],
    ) -> Result<Option<bool>, MemoryError> {
        let Ok(edges) = self.edges.try_borrow() else {
            return Ok(None);
        };
        for edge in edges.iter() {
            if edge.provider != provider
                || edge.algorithm != algorithm
                || edge.signed.len() != signed.len()
                || edge.signature.len() != signature.len()
                || edge.spki.len() != spki.len()
            {
                continue;
            }
            // Compared octets are data-dependent work of this operation.
            self.memory
                .charge_work((signed.len() + signature.len() + spki.len()) as u64)?;
            if *edge.signed == *signed && *edge.signature == *signature && *edge.spki == *spki {
                return Ok(Some(edge.valid));
            }
        }
        Ok(None)
    }

    /// Keeps the provider's answer. Storage the account refuses only leaves
    /// the answer unkept: a later use verifies again.
    fn record(
        &self,
        provider: usize,
        algorithm: crate::provider::X509SignatureAlgorithm,
        signed: &[u8],
        signature: &[u8],
        spki: &[u8],
        valid: bool,
    ) {
        let copy = |bytes: &[u8]| -> Result<OwnedVec<u8>, MemoryError> {
            let mut copy = self.memory.vector();
            copy.try_extend_from_slice(bytes)?;
            Ok(copy.into_owned())
        };
        let (Ok(signed), Ok(signature), Ok(spki)) = (copy(signed), copy(signature), copy(spki))
        else {
            return;
        };
        let Ok(mut edges) = self.edges.try_borrow_mut() else {
            return;
        };
        let _refused = edges.try_push(VerifiedEdge {
            provider,
            algorithm,
            signed,
            signature,
            spki,
            valid,
        });
    }
}

impl<W: Work> structured_pkix::path::Verify<W> for ProviderVerifier<'_> {
    type Error = X509ChainError;

    fn verify(
        &self,
        algorithm: &structured_pkix::algorithm::AlgorithmIdentifier<'_>,
        key: structured_pkix::path::EffectiveKey<'_>,
        signed: &[u8],
        signature: structured_pkix::signature::SignatureValue<'_>,
        execution: &W,
    ) -> Result<structured_pkix::path::Verified, Self::Error> {
        self.verify_with_key_check(algorithm, key, signed, signature, execution, |_| Ok(()))
    }
}

impl ProviderVerifier<'_> {
    fn verify_with_key_check<W: Work>(
        &self,
        algorithm: &structured_pkix::algorithm::AlgorithmIdentifier<'_>,
        key: structured_pkix::path::EffectiveKey<'_>,
        signed: &[u8],
        signature: structured_pkix::signature::SignatureValue<'_>,
        execution: &W,
        check: impl FnOnce(&[u8]) -> Result<(), X509ChainError>,
    ) -> Result<structured_pkix::path::Verified, X509ChainError> {
        let key_algorithm = key.key().algorithm();
        let parameters = key.parameters();
        execution
            .charge_work(
                algorithm.as_bytes().len() as u64
                    + key_algorithm.algorithm().as_bytes().len() as u64
                    + parameters.map_or(0, |bytes| bytes.len() as u64),
            )
            .map_err(|reason| {
                X509ChainError::Processing(structured_pkix::Error::resource(
                    reason,
                    "certificate.signature",
                    0,
                ))
            })?;
        let original_signature = signature;
        let signature = signature
            .octets()
            .ok_or_else(|| X509ChainError::InvalidDer {
                kind: "certificate signature",
                message: "signature is not octet-aligned".into(),
            })?;
        // Permission and capability checks precede inherited-key allocation.
        let algorithm = signature_algorithm(*algorithm, execution)?;
        crate::policy::KeyTrustPolicy::check_certificate_signature_algorithm(
            algorithm,
            self.allowed,
        )?;
        self.provider.require_capability(
            crate::provider::ProviderCapability::VerifyCertificate(algorithm),
        )?;
        if matches!(
            algorithm,
            crate::provider::X509SignatureAlgorithm::Dsa(_)
                | crate::provider::X509SignatureAlgorithm::Ecdsa(_)
        ) {
            // RFC 3279 §2.2: decode at the original signature offset/depth,
            // funded by the same source and current operation as the key.
            // https://www.rfc-editor.org/rfc/rfc3279#section-2.2
            let mut reader = original_signature
                .reader_in(execution)
                .map_err(X509ChainError::Processing)?;
            structured_pkix::signature::DssValue::read(&mut reader, "certificate.signature")
                .map_err(X509ChainError::Processing)?;
        }
        if matches!(algorithm, crate::provider::X509SignatureAlgorithm::Dsa(_))
            && key_algorithm.algorithm().as_bytes() == ID_DSA
            && parameters.is_none()
        {
            // RFC 5280 6.1.4(e) needs the prospective path's working parameters.
            // An isolated discovery edge cannot prove rejection from their absence.
            // https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.4
            return Ok(structured_pkix::path::Verified::Unsupported);
        }
        // X.509 keeps the DSTU 4145 value in an OCTET STRING inside the BIT
        // STRING; CMS carries the same octets directly in SignerInfo.
        #[cfg(feature = "dstu4145")]
        let signature = if matches!(
            algorithm,
            crate::provider::X509SignatureAlgorithm::Dstu4145 { .. }
        ) {
            use structured_asn1::{Tag, universal};
            let mut reader = original_signature
                .reader_in(execution)
                .map_err(X509ChainError::Processing)?;
            match reader.next_element() {
                Ok(Some(element))
                    if element.tag() == Tag::primitive(universal::OCTET_STRING)
                        && reader.is_empty() =>
                {
                    element.contents()
                }
                _ => return Ok(structured_pkix::path::Verified::No),
            }
        } else {
            signature
        };
        // The provider's identity: answers of another provider are never reused.
        let provider = core::ptr::from_ref(self.provider).cast::<()>() as usize;
        let verify = |spki: &[u8]| {
            check(spki)?;
            if let Some(edges) = self.edges
                && let Some(valid) = edges
                    .lookup(provider, algorithm, signed, signature, spki)
                    .map_err(|reason| {
                        X509ChainError::Processing(structured_pkix::Error::resource(
                            reason,
                            "certificate.signature",
                            0,
                        ))
                    })?
            {
                return Ok(valid);
            }
            let valid = self
                .provider
                .verify_x509_signature(algorithm, signed, signature, spki)
                .map_err(X509ChainError::from)?;
            if let Some(edges) = self.edges {
                edges.record(provider, algorithm, signed, signature, spki, valid);
            }
            Ok(valid)
        };
        // RFC 5280 6.1.4(e): inherit only the effective working-key parameters.
        // Shared framing retains source provenance; the provider buffer is paid.
        // https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.4
        let valid = with_effective_spki(key, execution, verify)?;
        Ok(if valid {
            structured_pkix::path::Verified::Yes
        } else {
            structured_pkix::path::Verified::No
        })
    }
}

/// Digests this crate implements, by their shared PKIX identity.
pub(crate) fn digest_algorithm(
    value: structured_pkix::algorithm::digest::Algorithm,
) -> Option<super::DigestAlgorithm> {
    use structured_pkix::algorithm::digest::Algorithm as Hash;
    Some(match value {
        Hash::Sha1 => super::DigestAlgorithm::Sha1,
        Hash::Sha224 => super::DigestAlgorithm::Sha224,
        Hash::Sha256 => super::DigestAlgorithm::Sha256,
        Hash::Sha384 => super::DigestAlgorithm::Sha384,
        Hash::Sha512 => super::DigestAlgorithm::Sha512,
        Hash::Sha3_224 => super::DigestAlgorithm::Sha3_224,
        Hash::Sha3_256 => super::DigestAlgorithm::Sha3_256,
        Hash::Sha3_384 => super::DigestAlgorithm::Sha3_384,
        Hash::Sha3_512 => super::DigestAlgorithm::Sha3_512,
        #[cfg(feature = "dstu4145")]
        Hash::Gost34311 => super::DigestAlgorithm::Gost34311,
        #[cfg(feature = "dstu4145")]
        Hash::Kupyna256 => super::DigestAlgorithm::Dstu7564_256,
        _ => return None,
    })
}

fn signature_algorithm<W: Work>(
    identifier: structured_pkix::algorithm::AlgorithmIdentifier<'_>,
    execution: &W,
) -> Result<crate::provider::X509SignatureAlgorithm, X509ChainError> {
    if let Some(algorithm) = known_signature_algorithm(identifier, execution)? {
        return Ok(algorithm);
    }
    // Preserve branch-local discovery semantics for unknown identifiers.
    // PKIX has already validated the OID's original encoding; its dotted
    // text is rendered under the current operation's account.
    let memory = execution.memory();
    let resource = |reason| {
        X509ChainError::Processing(structured_pkix::Error::resource(
            reason,
            "certificate.signature",
            identifier.offset(),
        ))
    };
    let text = identifier.algorithm().text(memory).map_err(resource)?;
    Err(X509ChainError::UnsupportedSignatureAlgorithm {
        oid: text.as_str(memory).map_err(resource)?.to_owned(),
    })
}

/// The provider signature algorithm a PKIX identifier names, or `None` when
/// this crate implements no such algorithm or parameter set.
pub(crate) fn known_signature_algorithm<W: Work>(
    identifier: structured_pkix::algorithm::AlgorithmIdentifier<'_>,
    execution: &W,
) -> Result<Option<crate::provider::X509SignatureAlgorithm>, X509ChainError> {
    use crate::provider::X509SignatureAlgorithm as Signature;
    use structured_asn1::digest::Resolution;
    use structured_pkix::algorithm::signature::Algorithm;
    // Shared PKIX owns ASN.1 signature syntax and parameters, retaining the
    // original reader/depth and both source and current Work. The XML adapter
    // maps only provider capability; it never encodes/reparses the identifier.
    structured_pkix::algorithm::signature::with_algorithm(identifier, execution, |value| {
        Ok(match value {
            Some(Algorithm::RsaPkcs1v15(value)) => {
                digest_algorithm(value).map(Signature::RsaPkcs1v15)
            }
            Some(Algorithm::Dsa(value)) => digest_algorithm(value).map(Signature::Dsa),
            Some(Algorithm::Ecdsa(value)) => digest_algorithm(value).map(Signature::Ecdsa),
            Some(Algorithm::Ed25519) => Some(Signature::Ed25519),
            Some(Algorithm::Ed448) => Some(Signature::Ed448),
            #[cfg(feature = "dstu4145")]
            Some(Algorithm::Dstu4145(profile)) => {
                use structured_pkix::algorithm::{digest::Algorithm as Hash, dstu4145::ByteOrder};
                let digest = match profile.digest() {
                    Hash::Gost34311 => Some(super::DigestAlgorithm::Gost34311),
                    Hash::Kupyna256 => Some(super::DigestAlgorithm::Dstu7564_256),
                    _ => None,
                };
                digest.map(|digest| Signature::Dstu4145 {
                    digest,
                    big_endian: profile.byte_order() == ByteOrder::BigEndian,
                })
            }
            Some(Algorithm::MlDsa(set)) => Some(Signature::PostQuantum(match set {
                structured_pkix::algorithm::ml_dsa::ParameterSet::MlDsa44 => {
                    super::PqAlgorithm::MlDsa44
                }
                structured_pkix::algorithm::ml_dsa::ParameterSet::MlDsa65 => {
                    super::PqAlgorithm::MlDsa65
                }
                structured_pkix::algorithm::ml_dsa::ParameterSet::MlDsa87 => {
                    super::PqAlgorithm::MlDsa87
                }
            })),
            Some(Algorithm::RsaPss(parameters)) => {
                match parameters
                    .profile(execution)
                    .map_err(X509ChainError::Processing)?
                {
                    Resolution::Supported(profile) => {
                        match (
                            digest_algorithm(profile.hash()),
                            digest_algorithm(profile.mask_hash()),
                            profile
                                .salt()
                                .as_u64()
                                .and_then(|value| usize::try_from(value).ok()),
                        ) {
                            (Some(digest), Some(mgf_digest), Some(salt_len)) => {
                                Some(Signature::RsaPss {
                                    digest,
                                    mgf_digest,
                                    salt_len,
                                })
                            }
                            _ => None,
                        }
                    }
                    Resolution::Unsupported | Resolution::Malformed => None,
                }
            }
            None => {
                // Explicit existing compatibility capabilities outside the
                // shared resolver's documented set, not an engine fallback.
                let oid = identifier.algorithm().as_bytes();
                let parameters = identifier.parameters();
                match oid {
                    [0x2b, 0x0e, 0x03, 0x02, 0x1d]
                        if parameters.is_none() || identifier.has_null_parameter() =>
                    {
                        Some(Signature::RsaPkcs1v15(super::DigestAlgorithm::Sha1))
                    }
                    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x03]
                        if parameters.is_none() =>
                    {
                        Some(Signature::Dsa(super::DigestAlgorithm::Sha384))
                    }
                    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x04]
                        if parameters.is_none() =>
                    {
                        Some(Signature::Dsa(super::DigestAlgorithm::Sha512))
                    }
                    _ if parameters.is_none() => super::PqAlgorithm::ALL
                        .into_iter()
                        .find(|value| {
                            der::asn1::ObjectIdentifier::new_unwrap(value.oid()).as_bytes() == oid
                        })
                        .map(Signature::PostQuantum),
                    _ => None,
                }
            }
            _ => None,
        })
    })
    .map_err(X509ChainError::Processing)?
}

/// Certificate-path signature checks through the selected provider, under the
/// operation's certificate-signature permissions and issuer key-strength policy.
/// It verifies only keys of the supplied chain or anchor; any other key is a
/// processing error, so a discovery edge cannot borrow this permission.
pub struct CertificatePathVerifier<'a, 'p> {
    signatures: ProviderVerifier<'p>,
    chain: &'p [&'a Certificate<'a>],
    anchor: &'a Certificate<'a>,
    rsa_keys: crate::policy::RsaKeyPolicy,
    dsa_keys: crate::policy::DsaKeyPolicy,
    /// Account that reads issuer key material for the strength checks.
    certificates: CertificateSession,
}

impl<'a, 'p> CertificatePathVerifier<'a, 'p> {
    pub(crate) fn new(
        provider: &'p dyn crate::provider::CryptoProvider,
        trust: &'p crate::policy::KeyTrustPolicy,
        chain: &'p [&'a Certificate<'a>],
        anchor: &'a Certificate<'a>,
        certificates: CertificateSession,
    ) -> Self {
        Self {
            signatures: ProviderVerifier {
                provider,
                allowed: trust.certificate_signature_algorithms.as_ref(),
                edges: None,
            },
            chain,
            anchor,
            rsa_keys: trust.rsa_keys,
            dsa_keys: trust.dsa_keys,
            certificates,
        }
    }
}

impl<W: Work> structured_pkix::path::Verify<W> for CertificatePathVerifier<'_, '_> {
    type Error = X509ChainError;

    fn verify(
        &self,
        algorithm: &structured_pkix::algorithm::AlgorithmIdentifier<'_>,
        key: structured_pkix::path::EffectiveKey<'_>,
        signed: &[u8],
        signature: structured_pkix::signature::SignatureValue<'_>,
        execution: &W,
    ) -> Result<structured_pkix::path::Verified, Self::Error> {
        let raw = key.key().as_bytes();
        execution
            .charge_work(self.chain.len() as u64)
            .map_err(|reason| {
                X509ChainError::Processing(structured_pkix::Error::resource(
                    reason,
                    "issuer.public_key",
                    0,
                ))
            })?;
        let position = if core::ptr::eq(raw, self.anchor.tbs().public_key().as_bytes()) {
            self.chain.len()
        } else {
            self.chain
                .iter()
                .position(|certificate| {
                    core::ptr::eq(raw, certificate.tbs().public_key().as_bytes())
                })
                .ok_or_else(|| X509ChainError::InvalidDer {
                    kind: "issuer public key",
                    message: "key outside supplied path".into(),
                })?
        };
        self.signatures.verify_with_key_check(
            algorithm,
            key,
            signed,
            signature,
            execution,
            |effective| {
                super::x509::validate_issuer_spki_policy(
                    effective,
                    position,
                    self.rsa_keys,
                    self.dsa_keys,
                    &self.certificates,
                )
            },
        )
    }
}

/// CRL and OCSP signature checks. A responder's authority never lifts the
/// operation's key-strength policy, which no certificate path reaches here: the
/// signing certificate is a path's target, or has no path at all.
pub struct RevocationVerifier<'p> {
    signatures: ProviderVerifier<'p>,
    rsa_keys: crate::policy::RsaKeyPolicy,
    dsa_keys: crate::policy::DsaKeyPolicy,
    /// Account that reads the signing key for the strength checks.
    certificates: CertificateSession,
}

impl<'p> RevocationVerifier<'p> {
    pub(crate) fn new(
        provider: &'p dyn crate::provider::CryptoProvider,
        trust: &'p crate::policy::KeyTrustPolicy,
        certificates: CertificateSession,
    ) -> Self {
        Self {
            signatures: ProviderVerifier {
                provider,
                allowed: trust.certificate_signature_algorithms.as_ref(),
                edges: None,
            },
            rsa_keys: trust.rsa_keys,
            dsa_keys: trust.dsa_keys,
            certificates,
        }
    }
}

impl<W: Work> structured_pkix::path::Verify<W> for RevocationVerifier<'_> {
    type Error = X509ChainError;

    fn verify(
        &self,
        algorithm: &structured_pkix::algorithm::AlgorithmIdentifier<'_>,
        key: structured_pkix::path::EffectiveKey<'_>,
        signed: &[u8],
        signature: structured_pkix::signature::SignatureValue<'_>,
        execution: &W,
    ) -> Result<structured_pkix::path::Verified, Self::Error> {
        self.signatures.verify_with_key_check(
            algorithm,
            key,
            signed,
            signature,
            execution,
            |effective| {
                super::x509::validate_issuer_spki_policy(
                    effective,
                    0,
                    self.rsa_keys,
                    self.dsa_keys,
                    &self.certificates,
                )
            },
        )
    }
}

/// Key family of a standalone `SubjectPublicKeyInfo` algorithm identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpkiAlgorithm {
    RsaEncryption,
    RsaPss,
    Dsa,
    /// X9.42 `dhpublicnumber` (RFC 3279 section 2.3.3).
    Dh,
    Ec,
    Ed25519,
    Ed448,
    X25519,
    X448,
    PostQuantum(super::PqAlgorithm),
    Other,
}

/// What a standalone EC SPKI names for ECDSA verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EcNamedPoint {
    /// A curve this build verifies with, and the range of the SEC1 point.
    Supported(super::signature::EcCurve, core::ops::Range<usize>),
    /// A well-formed named curve this build does not verify with.
    UnsupportedCurve,
    /// Another key, explicit curve parameters or a malformed encoding.
    Malformed,
}

/// Structure of an RSA or EC public key, borrowed from its SPKI encoding.
pub(crate) enum PublicKey<'a> {
    Rsa(structured_pkix::key::rsa::PublicKey<'a>),
    Ec(structured_pkix::key::ec::PublicKey<'a>),
}

/// Who funds a certificate session's account, which decides what a spent
/// allowance means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccountOwner {
    /// An account of its own, bounded by the operation's X.509 policy: a
    /// spent allowance is that policy's resource violation.
    Operation,
    /// A query's account: a spent allowance is the query's, or one read's
    /// X.509 work ceiling, and stays the reader's resource refusal.
    Query,
}

/// A single account covers all candidates, nested decodes and retries.
#[derive(Debug)]
pub(crate) struct CertificateSession {
    parser: Parser,
    work_limit: usize,
    memory_limit: usize,
    owner: AccountOwner,
    /// Signatures this session's operation already verified.
    edges: VerifiedEdges,
}

impl CertificateSession {
    pub(crate) fn new(resources: &ResourcePolicy) -> Self {
        let (work_limit, memory_limit) = Self::limits(resources);
        let memory = Memory::new(Arc::new(MemoryAccount::new(memory_limit, work_limit)));
        Self::with_account(work_limit, memory_limit, memory, AccountOwner::Operation)
    }

    /// Certificate processing a query pays for: its storage and work charge
    /// `memory`, the query's account, while each read keeps the operation's
    /// X.509 work ceiling.
    pub(crate) fn for_query(resources: &ResourcePolicy, memory: &Memory) -> Self {
        let (work_limit, memory_limit) = Self::limits(resources);
        Self::with_account(
            work_limit,
            memory_limit,
            memory.clone(),
            AccountOwner::Query,
        )
    }

    fn limits(resources: &ResourcePolicy) -> (usize, usize) {
        (
            resources
                .max_x509_work
                .min(crate::hard_limits::X509_WORK_CEILING),
            resources
                .max_x509_workspace_bytes
                .min(crate::hard_limits::X509_WORKSPACE_BYTE_CEILING),
        )
    }

    /// Account for a standalone entry point that belongs to no operation, such
    /// as a direct verification helper or a key constructor: the default
    /// resource policy under the hard ceilings. Operation paths never use it;
    /// they read under the account derived from their compiled policy.
    pub(crate) fn standalone() -> Self {
        Self::new(&ResourcePolicy::default())
    }

    /// The bounded parser, keeping its fresh policy-limited account.
    pub(crate) fn into_parser(self) -> Parser {
        self.parser
    }

    pub(crate) fn share(&self) -> Self {
        Self::with_account(
            self.work_limit,
            self.memory_limit,
            self.memory().clone(),
            self.owner,
        )
    }

    fn with_account(
        work_limit: usize,
        memory_limit: usize,
        memory: Memory,
        owner: AccountOwner,
    ) -> Self {
        Self {
            owner,
            edges: VerifiedEdges::new(memory.clone()),
            parser: Parser::new(
                Encoding::Der,
                Limits {
                    max_depth: crate::hard_limits::ASN1_DEPTH_CEILING,
                    max_elements: work_limit as u64,
                    // This reader borrows contents; admission limits belong
                    // to each source boundary. Work and allocated capacity
                    // remain bounded even for caller-owned certificate bytes.
                    max_element_length: u64::MAX,
                    max_work: work_limit as u64,
                },
                memory,
            ),
            work_limit,
            memory_limit,
        }
    }

    pub(crate) fn require_resources(
        &self,
        resources: &ResourcePolicy,
    ) -> Result<(), PolicyViolation> {
        if self.work_limit != resources.max_x509_work
            || self.memory_limit != resources.max_x509_workspace_bytes
        {
            return Err(PolicyViolation::KeyTrust {
                reason: "certificate accounting must retain one immutable resource policy",
            });
        }
        Ok(())
    }

    pub(crate) fn memory(&self) -> &Memory {
        self.parser.memory()
    }

    /// The signatures this session's operation already verified.
    pub(crate) fn edges(&self) -> &VerifiedEdges {
        &self.edges
    }

    pub(crate) fn read<'a>(&'a self, bytes: &'a [u8]) -> Result<Certificate<'a>, X509ChainError> {
        Certificate::read(&self.parser, bytes, 0).map_err(|error| self.error(error))
    }

    /// Structural RSA or EC public key of a standalone SPKI, read with this
    /// session's work.
    pub(crate) fn read_public_key<'a>(
        &'a self,
        spki: &'a [u8],
    ) -> Result<PublicKey<'a>, structured_pkix::Error> {
        use structured_pkix::key::{ec, rsa};
        self.with_public_key_info(spki, |info, execution| {
            // Each reader repeats the algorithm check, paid; this only dispatches.
            if info.algorithm().algorithm() == structured_pkix::oid::EC_PUBLIC_KEY {
                ec::read(
                    structured_pkix::path::EffectiveKey::standing(info),
                    execution,
                )
                .map(PublicKey::Ec)
            } else {
                rsa::read(info, execution).map(PublicKey::Rsa)
            }
        })
    }

    pub(crate) fn read_dsa_public_key<'a>(
        &'a self,
        spki: &'a [u8],
    ) -> Result<structured_pkix::key::dsa::PublicKey<'a>, structured_pkix::Error> {
        self.with_public_key_info(spki, |info, execution| {
            structured_pkix::key::dsa::read(
                structured_pkix::path::EffectiveKey::standing(info),
                execution,
            )
        })
    }

    /// X9.42 DH key of a standalone SPKI with its written domain parameters
    /// (RFC 3279 section 2.3.3); group validity is the agreement's decision.
    pub(crate) fn read_dh_public_key<'a>(
        &'a self,
        spki: &'a [u8],
    ) -> Result<structured_pkix::key::dh::PublicKey<'a>, structured_pkix::Error> {
        self.with_public_key_info(spki, |info, execution| {
            structured_pkix::key::dh::read(info, execution)
        })
    }

    /// RSA key of a standalone SPKI whose algorithm admits the signature
    /// scheme: PKCS#1 v1.5 when `pss` is `None`, otherwise RSASSA-PSS with
    /// `pss`. `None` is a non-matching or malformed key.
    ///
    /// `rsaEncryption` keys (NULL or absent parameters, as RFC 3279 2.3.1
    /// readers accept) admit both schemes. RFC 4055 section 3.3: an
    /// `id-RSASSA-PSS` key admits only PSS; its parameters, when present, fix
    /// both digests and the trailer and set a minimum salt. Readable written
    /// DEFAULT fields are recognized as RFC 4055 section 3.1 requires.
    /// <https://www.rfc-editor.org/rfc/rfc4055.html#section-3.3>
    ///
    /// # Errors
    /// The reader's resource refusal under this session's account.
    pub(crate) fn rsa_public_key<'a>(
        &'a self,
        spki: &'a [u8],
        pss: Option<super::RsaPssParameters>,
    ) -> Result<Option<structured_pkix::key::rsa::PublicKey<'a>>, structured_pkix::Error> {
        use structured_asn1::digest::Resolution;
        self.admitted_rsa_public_key(spki, |identifier, execution| {
            let algorithm = identifier.algorithm();
            if algorithm == structured_pkix::oid::RSA_ENCRYPTION {
                return Ok(identifier.has_null_parameter() || identifier.has_no_parameters());
            }
            let Some(signature) = pss else {
                return Ok(false);
            };
            if algorithm != structured_pkix::oid::RSASSA_PSS {
                return Ok(false);
            }
            let Some(reading) = structured_pkix::algorithm::pss::inspect(identifier, execution)?
            else {
                return Ok(true);
            };
            let Resolution::Supported(profile) = reading.parameters().profile(execution)? else {
                return Ok(false);
            };
            let minimum_salt = profile
                .salt()
                .as_u64()
                .and_then(|value| usize::try_from(value).ok());
            Ok(digest_algorithm(profile.hash()) == Some(signature.digest)
                && digest_algorithm(profile.mask_hash()) == Some(signature.mgf_digest)
                && minimum_salt.is_some_and(|minimum| signature.salt_len >= minimum))
        })
    }

    /// RFC 8410 raw public key of a standalone SPKI, or `None` for another
    /// algorithm, present parameters or a wrong key width.
    ///
    /// # Errors
    /// The reader's resource refusal under this session's account.
    pub(crate) fn rfc8410_public_key<'a>(
        &'a self,
        spki: &'a [u8],
    ) -> Result<Option<structured_pkix::key::rfc8410::PublicKey<'a>>, structured_pkix::Error> {
        refused_as_none(self.with_public_key_info(spki, |info, execution| {
            structured_pkix::key::rfc8410::read(info, execution)
        }))
    }

    /// Key family named by a standalone SPKI's algorithm identifier.
    ///
    /// # Errors
    /// The shared reader's refusal, keeping resource exhaustion distinct.
    pub(crate) fn spki_algorithm(
        &self,
        spki: &[u8],
    ) -> Result<SpkiAlgorithm, structured_pkix::Error> {
        self.with_public_key_info(spki, |info, _| {
            let algorithm = info.algorithm().algorithm();
            Ok(if algorithm == structured_pkix::oid::RSA_ENCRYPTION {
                SpkiAlgorithm::RsaEncryption
            } else if algorithm == structured_pkix::oid::RSASSA_PSS {
                SpkiAlgorithm::RsaPss
            } else if algorithm == structured_pkix::oid::EC_PUBLIC_KEY {
                SpkiAlgorithm::Ec
            } else if algorithm.as_bytes() == ID_DSA {
                SpkiAlgorithm::Dsa
            } else if algorithm == structured_pkix::oid::ED25519 {
                SpkiAlgorithm::Ed25519
            } else if algorithm == structured_pkix::oid::ED448 {
                SpkiAlgorithm::Ed448
            } else if algorithm == structured_pkix::key::dh::IDENTIFIER {
                SpkiAlgorithm::Dh
            } else if algorithm.as_bytes() == ID_X25519 {
                SpkiAlgorithm::X25519
            } else if algorithm.as_bytes() == ID_X448 {
                SpkiAlgorithm::X448
            } else if let Some(parameter) = super::PqAlgorithm::from_oid(algorithm.as_bytes()) {
                SpkiAlgorithm::PostQuantum(parameter)
            } else {
                SpkiAlgorithm::Other
            })
        })
    }

    /// Supported named curve and range of the SEC1 point inside a standalone
    /// EC SPKI.
    ///
    /// # Errors
    /// The reader's resource refusal under this session's account.
    pub(crate) fn ec_named_point(
        &self,
        spki: &[u8],
    ) -> Result<EcNamedPoint, structured_pkix::Error> {
        let Some(PublicKey::Ec(key)) = refused_as_none(self.read_public_key(spki))? else {
            return Ok(EcNamedPoint::Malformed);
        };
        let structured_pkix::key::ec::Curve::Named(curve) = key.curve() else {
            // Explicit parameters are a curve choice RFC 5480 §2.1.1 forbids
            // in PKIX, not one of the named curves this build lacks.
            return Ok(EcNamedPoint::Malformed);
        };
        let Some(curve) = super::signature::EcCurve::from_oid_bytes(curve.as_bytes()) else {
            return Ok(EcNamedPoint::UnsupportedCurve);
        };
        // The SPKI is read at document offset zero, so source offsets index it.
        let Ok(start) = usize::try_from(key.offset()) else {
            return Ok(EcNamedPoint::Malformed);
        };
        Ok(start
            .checked_add(key.as_bytes().len())
            .map_or(EcNamedPoint::Malformed, |end| {
                EcNamedPoint::Supported(curve, start..end)
            }))
    }

    /// RSA key of a standalone SPKI whose algorithm identifier `admit` accepts.
    /// `None` is a refused identifier or a malformed key.
    ///
    /// # Errors
    /// The reader's resource refusal under this session's account.
    pub(crate) fn admitted_rsa_public_key<'a>(
        &'a self,
        spki: &'a [u8],
        admit: impl FnOnce(
            structured_pkix::AlgorithmIdentifier<'a>,
            &structured_asn1::memory::Execution<'_>,
        ) -> Result<bool, structured_pkix::Error>,
    ) -> Result<Option<structured_pkix::key::rsa::PublicKey<'a>>, structured_pkix::Error> {
        refused_as_none(self.with_public_key_info(spki, |info, execution| {
            if !admit(info.algorithm(), execution)? {
                return Ok(None);
            }
            structured_pkix::key::rsa::read(info, execution).map(Some)
        }))
        .map(Option::flatten)
    }

    /// Reads exactly one standalone SPKI under this session's work and hands
    /// its borrowed structure to `inspect`.
    pub(crate) fn with_public_key_info<'a, T>(
        &'a self,
        spki: &'a [u8],
        inspect: impl FnOnce(
            structured_pkix::PublicKeyInfo<'a>,
            &structured_asn1::memory::Execution<'_>,
        ) -> Result<T, structured_pkix::Error>,
    ) -> Result<T, structured_pkix::Error> {
        use structured_pkix::key::PublicKeyInfo;
        use structured_pkix::{Error, ErrorCode};
        const FIELD: &str = "subjectPublicKeyInfo";
        let encoding = |error: structured_asn1::Error| {
            Error::new(ErrorCode::Encoding(error.code()), FIELD, error.offset())
        };
        let mut reader = self.parser.read(spki, 0).map_err(encoding)?;
        let element = reader
            .next_element()
            .map_err(encoding)?
            .ok_or_else(|| Error::new(ErrorCode::MissingField, FIELD, 0))?;
        let info = PublicKeyInfo::read_element(&reader, &element, FIELD)?;
        // RFC 5280 4.1.2.7: the encoding is exactly one SubjectPublicKeyInfo.
        if !reader.is_empty() {
            return Err(Error::new(ErrorCode::TrailingData, FIELD, reader.offset()));
        }
        let execution = reader.execution();
        inspect(info, &execution)
    }

    pub(crate) fn read_crl<'a>(
        &'a self,
        bytes: &'a [u8],
    ) -> Result<structured_pkix::crl::CertificateList<'a>, X509ChainError> {
        structured_pkix::crl::CertificateList::read(&self.parser, bytes, 0)
            .map_err(|error| self.error(error))
    }

    /// A shared-reader failure under this session's limits, as a parse error.
    pub(crate) fn parse_failure(&self, error: structured_pkix::Error) -> super::ParseError {
        self.error(error).into()
    }

    #[cfg(test)]
    pub(crate) fn metadata(
        &self,
        bytes: &[u8],
    ) -> Result<super::parse::ParsedX509Certificate, X509ChainError> {
        let certificate = self.read(bytes)?;
        super::parse::certificate_metadata(&certificate, self).map_err(|error| match error {
            super::ParseError::Policy(error) => X509ChainError::Policy(error),
            super::ParseError::Certificate(error) => X509ChainError::Processing(error),
            error => X509ChainError::InvalidDer {
                kind: "certificate metadata",
                message: error.to_string(),
            },
        })
    }

    pub(crate) fn error(&self, error: structured_pkix::Error) -> X509ChainError {
        match self.resource_violation(&error) {
            Some(violation) => violation.into(),
            None => X509ChainError::Processing(error),
        }
    }

    /// The policy violation a shared-reader resource refusal represents under
    /// this session's limits; `None` for any other refusal.
    pub(crate) fn resource_violation(
        &self,
        error: &structured_pkix::Error,
    ) -> Option<PolicyViolation> {
        use structured_asn1::{ErrorCode, Limit};
        // A query's spent allowance is not the operation policy's to report.
        if !error.is_resource() || self.owner == AccountOwner::Query {
            return None;
        }
        let memory = matches!(
            error.code(),
            structured_pkix::ErrorCode::Encoding(
                ErrorCode::LimitExceeded(Limit::Memory)
                    | ErrorCode::AllocatorExhausted
                    | ErrorCode::CapacityOverflow
            )
        );
        Some(PolicyViolation::ResourceLimitExceeded {
            resource: if memory {
                resource_name::X509_WORKSPACE_BYTES
            } else {
                resource_name::X509_WORK
            },
            maximum: if memory {
                self.memory_limit
            } else {
                self.work_limit
            },
        })
    }
}

/// A reader result where only a resource refusal stays an error; any other
/// refusal (another algorithm, a malformed encoding) is an absent key.
fn refused_as_none<T>(
    result: Result<T, structured_pkix::Error>,
) -> Result<Option<T>, structured_pkix::Error> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.is_resource() => Err(error),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::X509NameSyntax;
    use structured_pkix::path::{EffectiveKey, Verified, Verify as _};

    fn dsa_projection_sources(written: Option<der::asn1::AnyRef<'_>>) -> (Vec<u8>, Vec<u8>) {
        use der::{Decode as _, Encode as _};
        let parameters = der::asn1::AnyRef::from_der(&[0x30, 9, 2, 1, 23, 2, 1, 11, 2, 1, 2])
            .expect("structural DSA parameters");
        let spki = |parameters| {
            pkcs8::SubjectPublicKeyInfoRef {
                algorithm: pkcs8::AlgorithmIdentifierRef {
                    oid: dsa::OID,
                    parameters,
                },
                subject_public_key: der::asn1::BitStringRef::new(0, &[2, 1, 1])
                    .expect("octet-aligned DSA public component"),
            }
            .to_der()
            .expect("test DSA SPKI encoding")
        };
        // A small structural certificate, not an authenticated path. Projecting
        // its EffectiveKey tests framing/provenance, never signature acceptance.
        let algorithm = [0x30, 9, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x38, 4, 3];
        let mut tbs = vec![2, 1, 1];
        tbs.extend_from_slice(&algorithm);
        let name = [0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 12, 1, b'x'];
        tbs.extend_from_slice(&name);
        tbs.extend_from_slice(b"\x30\x1e\x17\x0d250101000000Z\x17\x0d270101000000Z");
        tbs.extend_from_slice(&name);
        tbs.extend_from_slice(&spki(written));
        let mut certificate = vec![
            0x30,
            u8::try_from(tbs.len() + 2 + algorithm.len() + 4)
                .expect("test certificate fits short-form length"),
        ];
        certificate.extend_from_slice(&[
            0x30,
            u8::try_from(tbs.len()).expect("test TBS fits short-form length"),
        ]);
        certificate.extend_from_slice(&tbs);
        certificate.extend_from_slice(&algorithm);
        certificate.extend_from_slice(&[3, 2, 0, 0]);
        (spki(Some(parameters)), certificate)
    }

    fn projected_dsa<'a>(
        session: &'a CertificateSession,
        issuer: &'a [u8],
        subject: &'a Certificate<'a>,
    ) -> EffectiveKey<'a> {
        session
            .with_public_key_info(issuer, |info, work| {
                EffectiveKey::standing(info).subject(subject, work)
            })
            .expect("project original inherited DSA parameters")
    }

    #[test]
    fn shared_effective_spki_preserves_original_sources_and_retained_capacity() {
        // A projection is one accounted provider buffer, not a rewritten
        // certificate or a retained parser/operation borrow.
        let (issuer, certificate) = dsa_projection_sources(None);
        let original = certificate.clone();
        let session = CertificateSession::new(&ResourcePolicy::default());
        let subject = session.read(&certificate).expect("structural DSA subject");
        let key = projected_dsa(&session, &issuer, &subject);
        let before = session.memory().used();
        let result = materialize_effective_spki(key, session.memory())
            .expect("shared effective SPKI framing");
        assert_eq!(&*result, issuer);
        assert_eq!(certificate, original);
        assert_eq!(session.memory().used() - before, result.capacity());
        drop(result);
        assert_eq!(session.memory().used(), before);
    }

    #[test]
    fn shared_signature_resolution_preserves_current_work_and_parameters() {
        // Retained identifiers borrow their source provenance; a new query
        // cannot reset its own work ceiling or accept ECDSA NULL parameters.
        let session = CertificateSession::new(&ResourcePolicy::default());
        let bytes = b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
        let mut reader = session
            .parser
            .read(bytes, 400)
            .expect("funded original reader");
        let element = reader
            .next_element()
            .expect("encoded sequence")
            .expect("one identifier");
        let identifier = structured_pkix::algorithm::read(&reader, &element, "signatureAlgorithm")
            .expect("valid ECDSA identifier");
        assert_eq!(
            signature_algorithm(identifier, session.memory()).expect("supported ECDSA signature"),
            crate::provider::X509SignatureAlgorithm::Ecdsa(super::super::DigestAlgorithm::Sha256)
        );
        let refused = Memory::new(std::sync::Arc::new(
            structured_asn1::memory::MemoryAccount::new(0, 0),
        ));
        assert!(
            matches!(signature_algorithm(identifier, &refused), Err(X509ChainError::Processing(error)) if error.is_resource())
        );
        let bad = b"\x30\x0c\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x05\x00";
        let mut reader = session
            .parser
            .read(bad, 700)
            .expect("funded malformed-parameter source");
        let element = reader
            .next_element()
            .expect("encoded sequence")
            .expect("one bad identifier");
        let identifier = structured_pkix::algorithm::read(&reader, &element, "signatureAlgorithm")
            .expect("structurally valid identifier");
        assert!(
            matches!(signature_algorithm(identifier, session.memory()), Err(X509ChainError::Processing(error)) if !error.is_resource() && error.offset() >= 700)
        );
    }

    #[test]
    fn dsa_public_key_keeps_borrowed_components_and_absent_parameters() {
        // Structural inspection must not allocate bigints or invent parameters
        // for an isolated DSA key; the resolver requires the latter separately.
        let bytes =
            b"\x30\x12\x30\x09\x06\x07\x2a\x86\x48\xce\x38\x04\x01\x03\x05\x00\x02\x02\x00\x80";
        let session = CertificateSession::new(&ResourcePolicy::default());
        let key = session.read_dsa_public_key(bytes).expect("DSA structure");
        assert!(key.parameters().is_none());
        assert_eq!(key.y().as_bytes(), [0x80]);
        assert_eq!(key.y().integer().as_bytes(), [0, 0x80]);
        assert_eq!(key.y().as_bytes().as_ptr(), bytes[19..].as_ptr());
    }

    #[test]
    fn algorithm_inspection_faults_never_become_strict_crypto_identifiers() {
        // The released inspection API preserves diagnostic bytes and offsets;
        // our Certificate/CRL crypto path must still require strict identifiers.
        let session = CertificateSession::new(&ResourcePolicy::default());
        let bytes = [0x30, 0x05, 0x06, 0x01, 0x2a, 0x25, 0x00];
        let mut reader = session
            .parser
            .read(&bytes, 500)
            .expect("funded source reader");
        let element = reader
            .next_element()
            .expect("structural sequence")
            .expect("one algorithm element");
        let reading = structured_pkix::algorithm::read_inspection(&reader, &element, "algorithm")
            .expect("recoverable parameter fault");
        assert!(reading.fault().is_some());
        assert!(reading.identifier().is_none());
        assert_eq!(reading.parameters(), Some(&bytes[5..]));
        assert_eq!(
            reading
                .parameters_span()
                .expect("original parameter range")
                .start,
            505
        );
        assert!(std::ptr::eq(reading.as_bytes().as_ptr(), bytes.as_ptr()));
        assert!(structured_pkix::algorithm::read(&reader, &element, "algorithm").is_err());
    }

    #[test]
    fn shared_general_name_queries_keep_semantics_and_work_limits() {
        // GeneralName equality is not raw text equality or mailbox local-part folding.
        use structured_pkix::general_name::{self, GeneralName};
        let session = CertificateSession::new(&ResourcePolicy::default());
        for (left, right, expected) in [
            (
                GeneralName::Dns("EXAMPLE.test"),
                GeneralName::Dns("example.TEST"),
                true,
            ),
            (
                GeneralName::Email("User@example.test"),
                GeneralName::Email("user@example.test"),
                false,
            ),
            (
                GeneralName::Uri("HTTP://Example.test:80/a/../%7e"),
                GeneralName::Uri("http://example.test/~"),
                true,
            ),
        ] {
            assert_eq!(
                left.matches(&right, session.memory())
                    .expect("funded GeneralName comparison"),
                expected
            );
        }
        let resources = ResourcePolicy {
            max_x509_work: 1,
            ..Default::default()
        };
        let limited = CertificateSession::new(&resources);
        let reader = limited
            .parser
            .read(&[], 500)
            .expect("empty producing reader");
        let error = general_name::matches(
            &reader,
            &GeneralName::Dns("example.test"),
            &GeneralName::Dns("EXAMPLE.test"),
            777,
            "certificate.generalName",
        )
        .expect_err("GeneralName work must be denied");
        assert!(error.is_resource());
        assert_eq!(error.offset(), 777);
        assert!(matches!(limited.error(error), X509ChainError::Policy(_)));
    }

    #[test]
    fn xml_name_adapter_preserves_escaped_delimiters_and_spaces() {
        // XML formatting tolerance must not erase escaped DN value bytes.
        let session = CertificateSession::new(&ResourcePolicy::default());
        for (input, expected) in [
            ("CN=Alice,O=Example", "CN=Alice,O=Example"),
            (" \tCN=Alice ,\n O=Example\r ", "CN=Alice,O=Example"),
            (
                r"CN=Alice\,Bob + OU=Ops\+Dev , O=Example",
                r"CN=Alice\,Bob+OU=Ops\+Dev,O=Example",
            ),
            (r"CN= Alice\ , O=Example", r"CN=\ Alice\ ,O=Example"),
            ("CN=Ștefan, O=Exemplu", "CN=Ștefan,O=Exemplu"),
        ] {
            let adapted = xml_name_text(input, session.memory()).expect("lexical adaptation");
            assert_eq!(
                adapted.text(session.memory()).expect("funded text"),
                expected
            );
            let _ = session
                .selector(input, X509NameSyntax::Rfc4514)
                .expect("strict shared selector");
        }
        let canonical =
            xml_name_text("CN=Alice,O=Example", session.memory()).expect("canonical text");
        assert!(matches!(canonical, XmlNameText::Borrowed(_)));
        assert_eq!(session.memory().used(), 0);
    }

    #[test]
    fn xml_name_adapter_reserves_before_rewriting() {
        // Input scans and any rewritten storage belong to the operation account.
        let memory = Memory::new(Arc::new(MemoryAccount::new(0, 0)));
        assert!(xml_name_text("CN=Alice", &memory).is_err());
        assert_eq!(memory.work_used(), 0);
        assert_eq!(memory.used(), 0);
        let memory = Memory::new(Arc::new(MemoryAccount::new(0, 4096)));
        assert!(xml_name_text(" CN=Alice ", &memory).is_err());
        assert_eq!(memory.used(), 0);
    }

    #[test]
    fn xml_name_selector_whitespace_and_rfc1779_forms() {
        // XML formatting whitespace (the four XML whitespace characters) at
        // the element's ends and around ',' and '+' is accepted, as RFC 4514
        // 3 lets a reader recognize other representations and allows none of
        // it in a valid string; value-end whitespace is insignificant to the
        // RFC 4518 match anyway. RFC 1779 and RFC 2253 4 forms that RFC 4514
        // invalidates (space or tab before '=', ';' separators, quoted values,
        // the `OID.` prefix) are refused.
        let session = CertificateSession::new(&ResourcePolicy::default());
        for accepted in [
            "CN=a, O=b",
            "CN=a,\tO=b",
            "CN=a,\nO=b",
            "CN=a\n,O=b",
            "CN=a ,O=b",
            "CN= a,O=b",
            "CN=\ta,O=b",
            "\n  CN=a,O=b\n",
        ] {
            assert!(
                session.names_equal(accepted, "CN=a,O=b").expect("accepted"),
                "{accepted:?}"
            );
        }
        assert!(
            session
                .names_equal("CN=a\tb,O=c", "CN=a b,O=c")
                .expect("an inner tab is a value character")
        );
        for refused in [
            "CN =a,O=b",
            "CN\t=a,O=b",
            "CN=a;O=b",
            "CN=a; O=b",
            "CN=\"a\",O=b",
            "OID.2.5.4.3=a,O=b",
        ] {
            assert!(
                session.names_equal(refused, "CN=a,O=b").is_err(),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_query_selector_parse_is_admitted_by_the_query_itself() {
        // The query can be an execution with a tighter ceiling than the
        // account it shares. Adapting the XML text fits that ceiling; the
        // strict parse, which charges 64 units a byte, does not, so the
        // selector is refused instead of being paid by the account alone.
        let text = "CN=Alice,O=Example";
        let account = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 30)));
        let adaptation = 12 * text.len() as u64 + 1;
        let parser = Parser::new(
            Encoding::Der,
            Limits {
                max_work: adaptation + 16,
                ..Limits::default()
            },
            account.clone(),
        );
        let reader = parser.read(&[], 0).expect("an empty source opens");
        let execution = reader.execution();
        let session = CertificateSession::for_query(&ResourcePolicy::default(), &account);
        assert!(
            session
                .selector_in(text, crate::policy::X509NameSyntax::Rfc4514, &execution)
                .is_err(),
            "the strict parse ran outside the query's ceiling"
        );
        assert!(
            session
                .selector_in(text, crate::policy::X509NameSyntax::Rfc4514, &account)
                .is_ok(),
            "the same selector parses under an ample query"
        );
    }

    #[test]
    fn xml_name_selector_reads_the_policy_syntax() {
        // XmlSec reads what libxmlsec1 reads: white space before '=', quoted
        // values, and ';' as a character of the value. EuDss reads RFC 1779
        // 2.3 as Java's X500Principal does for EU DSS: ';' separates RDNs, `OID.` prefixes a dotted type,
        // values may be quoted. Each names the same certificate name as its
        // RFC 4514 rendering; what neither syntax reads stays refused.
        // https://www.rfc-editor.org/rfc/rfc1779#section-2.3
        use crate::policy::X509NameSyntax::{EuDss, XmlSec};
        let session = CertificateSession::new(&ResourcePolicy::default());
        let equal = |syntax, surface: &str, canonical: &str| {
            session
                .names_equal_in(surface, canonical, syntax)
                .unwrap_or_else(|error| panic!("{syntax:?} {surface:?}: {error}"))
        };
        for (syntax, surface, canonical) in [
            (XmlSec, "CN =a,O=b", "CN=a,O=b"),
            (XmlSec, "CN=\"a\",O=b", "CN=a,O=b"),
            (XmlSec, "CN=\"a, b\",O=c", "CN=a\\, b,O=c"),
            (XmlSec, "CN=a;O=b", "CN=a\\;O=b"),
            (XmlSec, "CN=a; O=b", "CN=a\\; O=b"),
            (XmlSec, "CN=a,O=b", "CN=a,O=b"),
            (EuDss, "CN=a;O=b", "CN=a,O=b"),
            (EuDss, "CN=a; O=b", "CN=a,O=b"),
            (EuDss, "CN\t=a,O=b", "CN=a,O=b"),
            (EuDss, "OID.2.5.4.3=a,O=b", "CN=a,O=b"),
            (EuDss, "oid.2.5.4.3=a;O=b", "CN=a,O=b"),
            (EuDss, "CN=\"a;b\";O=c", "CN=a\\;b,O=c"),
            (EuDss, "CN=\"a \\\" b\",O=c", "CN=a \\\" b,O=c"),
            // A hexadecimal pair inside quotes is the octet it names, as
            // libxmlsec1's escaped-string reader and OpenJDK's AVA read it.
            (EuDss, "CN=\"\\41\",O=b", "CN=A,O=b"),
            (XmlSec, "CN=\"\\41\",O=b", "CN=A,O=b"),
            (XmlSec, "CN=\"\\c3\\a9\",O=b", "CN=é,O=b"),
            // libxmlsec1 drops a backslash before any other character; Java,
            // which EU DSS reads with, takes only an RFC 1779 special there.
            (XmlSec, "CN=\"\\q\",O=b", "CN=q,O=b"),
            (EuDss, "CN=\"a\\,b\",O=c", "CN=a\\,b,O=c"),
        ] {
            assert!(equal(syntax, surface, canonical), "{syntax:?} {surface:?}");
        }
        // libxmlsec1 skips only spaces after '=' (RFC 4514 2.4): other white
        // space there belongs to the value, which matching then prepares as
        // RFC 4518 2.2 and 2.6.1 do, mapping it to a space and dropping it at
        // the value's start, as OpenSSL's comparison drops it too.
        assert!(equal(XmlSec, "CN= a,O=b", "CN=a,O=b"));
        assert!(equal(XmlSec, "CN=\ta,O=b", "CN=a,O=b"));
        assert!(!equal(XmlSec, "CN=\tb,O=b", "CN=a,O=b"));
        // Distinct values stay distinct after rewriting.
        assert!(!equal(XmlSec, "CN=\"a\",O=b", "CN=b,O=b"));
        assert!(!equal(EuDss, "CN=a;O=b", "CN=a\\;O=b"));
        for (syntax, refused) in [
            (XmlSec, "CN=\"a,O=b"),
            (XmlSec, "CN=\"a\"x,O=b"),
            (XmlSec, "CN=a,"),
            (EuDss, "CN=a;"),
            (EuDss, "OID.=a,O=b"),
            (EuDss, "=a,O=b"),
            // An attribute type whose fourth byte falls inside a character
            // is refused, not sliced through.
            (EuDss, "abcé=value"),
            (EuDss, "€€=a"),
            (EuDss, "CN=\"\\q\",O=b"),
            (XmlSec, "CN=\"\\4x\",O=b"),
        ] {
            assert!(
                session.names_equal_in(refused, "CN=a,O=b", syntax).is_err(),
                "{syntax:?} {refused:?}"
            );
        }
    }

    #[test]
    fn xml_name_selector_preserves_pseudonym_case_exact_semantics() {
        // RFC 2985 5.2.9 assigns caseExactMatch, not caseIgnoreMatch.
        // https://www.rfc-editor.org/rfc/rfc2985.html#section-5.2.9
        let session = CertificateSession::new(&ResourcePolicy::default());
        assert!(
            !session
                .names_equal("pseudonym=Alice", "pseudonym=alice")
                .expect("supported pseudonym")
        );
        assert!(
            !session
                .names_equal("pseudonym=Straße", "pseudonym=STRASSE")
                .expect("supported Unicode pseudonym")
        );
        assert!(
            session
                .names_equal(r" pseudonym=\ Alice\  ", "pseudonym=Alice")
                .expect("insignificant space preparation")
        );
        let bytes = [
            0x30, 16, 0x31, 14, 0x30, 12, 6, 3, 0x55, 4, 65, 12, 5, b'A', b'l', b'i', b'c', b'e',
        ];
        let name = session.read_name(&bytes).expect("borrowed pseudonym Name");
        assert!(
            session
                .selector("pseudonym=Alice", X509NameSyntax::Rfc4514)
                .expect("same selector")
                .matches_name(&name, session.memory())
                .expect("same comparison")
        );
        assert!(
            !session
                .selector("pseudonym=alice", X509NameSyntax::Rfc4514)
                .expect("different selector")
                .matches_name(&name, session.memory())
                .expect("different comparison")
        );
    }

    #[test]
    fn name_wire_rendering_preserves_invalid_text_without_accepting_it_as_text() {
        // RFC 4514 2.4's #BER form preserves an AttributeValue encoding;
        // retaining bytes must not silently turn invalid UTF-8 into readable text.
        // https://www.rfc-editor.org/rfc/rfc4514.html#section-2.4
        let session = CertificateSession::new(&ResourcePolicy::default());
        let bytes = [0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 12, 1, 0xff];
        let name = session.read_name(&bytes).expect("wire Name");
        let text = name
            .rfc4514(session.memory())
            .expect("lossless wire rendering");
        assert_eq!(
            text.as_str(session.memory()).expect("rendered text"),
            "CN=#0C01FF"
        );
        let selector = session
            .selector("CN=#0C01FF", X509NameSyntax::Rfc4514)
            .expect("opaque selector");
        assert!(
            selector
                .matches_name(&name, session.memory())
                .expect("opaque wire identity")
        );
    }

    #[test]
    fn inherited_parameters_do_not_repair_written_dsa_null() {
        // RFC 3279 2.3.2 permits omission, not a NULL Dss-Parms value.
        // A synthesized provider key must not hide that original spelling.
        // https://www.rfc-editor.org/rfc/rfc3279#section-2.3.2
        let (issuer, certificate) = dsa_projection_sources(Some(der::asn1::AnyRef::NULL));
        let session = CertificateSession::new(&ResourcePolicy::default());
        let subject = session
            .read(&certificate)
            .expect("retain written NULL for inspection");
        let key = projected_dsa(&session, &issuer, &subject);
        let before = session.memory().used();
        let called = std::cell::Cell::new(false);
        let result = with_effective_spki(key, session.memory(), |_| {
            called.set(true);
            Ok(())
        });
        assert!(matches!(result, Err(X509ChainError::Processing(error))
            if !error.is_resource() && error.offset() > key.key().algorithm().offset()));
        assert!(!called.get());
        assert_eq!(session.memory().used(), before);
    }

    #[test]
    fn inherited_issuer_parameters_are_provided_without_changing_source() {
        // RFC 5280 6.1.4(e) supplies inherited parameters to the working key only.
        use der::{Decode as _, Encode as _};
        let y = [2, 1, 1];
        let parameters = [0x30, 9, 2, 1, 23, 2, 1, 11, 2, 1, 2];
        {
            let (issuer, certificate) = dsa_projection_sources(None);
            let source = certificate.clone();
            let session = CertificateSession::new(&ResourcePolicy::default());
            let subject = session
                .read(&certificate)
                .expect("DSA parameter-less subject");
            let key = projected_dsa(&session, &issuer, &subject);
            let before = session.memory().used();
            with_effective_spki(key, session.memory(), |effective| {
                let parsed =
                    pkcs8::SubjectPublicKeyInfoRef::from_der(effective).expect("effective SPKI");
                assert_eq!(
                    parsed
                        .algorithm
                        .parameters
                        .expect("inherited params")
                        .to_der()
                        .expect("DER"),
                    parameters
                );
                assert_eq!(parsed.subject_public_key.raw_bytes(), y);
                assert!(session.memory().used() >= effective.len());
                Ok(())
            })
            .expect("inherited key is supported");
            assert_eq!(certificate, source);
            assert_eq!(session.memory().used(), before);
        }
    }

    #[test]
    fn inherited_key_workspace_is_reserved_before_provider_execution() {
        // No cryptographic callback runs when the effective-key allocation is refused.
        let (issuer, certificate) = dsa_projection_sources(None);
        let session = CertificateSession::new(&ResourcePolicy::default());
        let subject = session
            .read(&certificate)
            .expect("funded source certificate");
        let key = projected_dsa(&session, &issuer, &subject);
        let current = Memory::new(Arc::new(MemoryAccount::new(0, 100_000)));
        let called = std::cell::Cell::new(false);
        let result = with_effective_spki(key, &current, |_| {
            called.set(true);
            Ok(())
        });
        assert!(matches!(result, Err(X509ChainError::Processing(error)) if error.is_resource()));
        assert!(!called.get());
        assert_eq!(current.used(), 0);
    }

    #[test]
    fn standalone_issuer_key_borrows_original_without_workspace() {
        // The ordinary path requires no normalization buffer or key copy.
        use der::Encode as _;
        let key = pkcs8::SubjectPublicKeyInfoRef {
            algorithm: pkcs8::AlgorithmIdentifierRef {
                oid: dsa::OID,
                parameters: None,
            },
            subject_public_key: der::asn1::BitStringRef::new(0, &[2, 1, 1]).expect("public bits"),
        }
        .to_der()
        .expect("SPKI encoding");
        let session = CertificateSession::new(&ResourcePolicy::default());
        let current = Memory::new(Arc::new(MemoryAccount::new(0, 0)));
        session
            .with_public_key_info(&key, |info, _| {
                with_effective_spki(EffectiveKey::standing(info), &current, |effective| {
                    assert_eq!(effective.as_ptr(), key.as_ptr());
                    assert_eq!(effective.len(), key.len());
                    Ok(())
                })
                .expect("ordinary key borrows original DER");
                Ok(())
            })
            .expect("read the original standalone SPKI");
        assert_eq!(current.used(), 0);
        assert_eq!(current.work_used(), 0);
    }

    #[test]
    fn effective_spki_obeys_exact_current_work_and_releases_failed_output() {
        // A retained foreign key must not substitute Memory for the current
        // local ceiling. Refusal after partial copying releases all capacity.
        let (issuer, certificate) = dsa_projection_sources(None);
        let session = CertificateSession::new(&ResourcePolicy::default());
        let subject = session.read(&certificate).expect("funded original subject");
        let key = projected_dsa(&session, &issuer, &subject);
        let measured = Memory::new(Arc::new(MemoryAccount::new(4096, 100_000)));
        let measuring_parser = Parser::new(
            Encoding::Der,
            Limits {
                max_work: 100_000,
                ..Limits::default()
            },
            measured.clone(),
        );
        let measuring_reader = measuring_parser
            .read(&[], 0)
            .expect("measurement execution");
        let measuring_work = measuring_reader.execution();
        drop(
            materialize_effective_spki(key, &measuring_work).expect("measure complete projection"),
        );
        let aggregate_required = measured.work_used();
        let local_required = 100_000 - measuring_work.work_remaining();
        assert!(aggregate_required > issuer.len());
        for local in [false, true] {
            let required = if local {
                local_required
            } else {
                aggregate_required
            };
            for limit in [0, required - 1, required] {
                let current = Memory::new(Arc::new(MemoryAccount::new(
                    4096,
                    if local { 100_000 } else { limit },
                )));
                let parser = Parser::new(
                    Encoding::Der,
                    Limits {
                        max_work: if local { limit as u64 } else { 100_000 },
                        ..Limits::default()
                    },
                    current.clone(),
                );
                let reader = parser.read(&[], 0).expect("bounded current execution");
                let called = std::cell::Cell::new(false);
                let result = with_effective_spki(key, &reader.execution(), |bytes| {
                    called.set(true);
                    assert_eq!(bytes, issuer);
                    Ok(())
                });
                if limit == required {
                    result
                        .unwrap_or_else(|error| panic!("local={local}, limit={limit}: {error:?}"));
                    assert!(called.get());
                    assert_eq!(current.work_used(), aggregate_required);
                } else {
                    assert!(
                        matches!(result, Err(X509ChainError::Processing(error)) if error.is_resource())
                    );
                    assert!(!called.get());
                }
                assert_eq!(current.used(), 0);
            }
        }
    }

    #[test]
    fn effective_spki_cannot_reset_its_original_source_ceiling() {
        // A fresh current account cannot buy back the retained key parser's
        // spent local work, and no provider/output allocation may run first.
        let (issuer, certificate) = dsa_projection_sources(None);
        let session = CertificateSession::new(&ResourcePolicy::default());
        let subject = session
            .read(&certificate)
            .expect("original source certificate");
        let key = projected_dsa(&session, &issuer, &subject);
        let source_reader = session
            .parser
            .read(&[], 0)
            .expect("original source execution");
        let source_work = source_reader.execution();
        source_work
            .charge_work(source_work.work_remaining() as u64)
            .expect("exhaust the original ceiling exactly");
        let current = Memory::new(Arc::new(MemoryAccount::new(4096, 100_000)));
        let called = std::cell::Cell::new(false);
        let result = with_effective_spki(key, &current, |_| {
            called.set(true);
            Ok(())
        });
        assert!(matches!(result, Err(X509ChainError::Processing(error)) if error.is_resource()));
        assert!(!called.get());
        assert_eq!(current.used(), 0);
        assert_eq!(current.work_used(), 0);
    }

    #[test]
    fn inherited_parameter_copy_keeps_its_independent_source_ceiling() {
        // Parameter bytes belong to the issuer's parser, not the subject's.
        // Leave only metadata admission: the subsequent copy must refuse even
        // though the current account can afford the entire output allocation.
        let (issuer, certificate) = dsa_projection_sources(None);
        let parent = CertificateSession::with_account(
            10_000,
            4096,
            Memory::new(Arc::new(MemoryAccount::new(4096, 100_000))),
            AccountOwner::Operation,
        );
        let target = CertificateSession::new(&ResourcePolicy::default());
        let subject = target
            .read(&certificate)
            .expect("independently parsed subject");
        let key = projected_dsa(&parent, &issuer, &subject);
        let parameters = key.parameters().expect("inherited original parameters");
        let at = (parameters.as_ptr() as usize - issuer.as_ptr() as usize) as u64;
        let reader = parent.parser.read(&[], 0).expect("issuer source execution");
        let work = reader.execution();
        assert!(work.work_remaining() > 1);
        work.charge_work((work.work_remaining() - 1) as u64)
            .expect("leave only parameter metadata admission");
        assert!(parent.memory().work_remaining() > 0);
        let current = Memory::new(Arc::new(MemoryAccount::new(4096, 100_000)));
        let called = std::cell::Cell::new(false);
        let result = with_effective_spki(key, &current, |_| {
            called.set(true);
            Ok(())
        });
        assert!(matches!(result, Err(X509ChainError::Processing(error))
            if error.is_resource() && error.offset() == at));
        assert!(!called.get());
        assert!(
            current.work_used() > 0,
            "framing and allocation were admitted"
        );
        assert_eq!(current.used(), 0, "partial output is released on refusal");
    }

    #[test]
    fn certificate_decoding_shares_work_across_failed_candidates() {
        // A malformed candidate still spends work; a retry cannot buy a fresh budget.
        let resources = ResourcePolicy {
            max_x509_work: 2,
            ..ResourcePolicy::default()
        };
        let session = CertificateSession::new(&resources);
        assert!(session.read(&[0x30, 0]).is_err());
        assert!(matches!(
            session.read(&[0x30, 0]),
            Err(X509ChainError::Policy(_))
        ));
    }

    #[test]
    fn certificate_parser_keeps_exact_signed_and_key_ranges() {
        // Shared decoding borrows the original authenticated bytes, with no re-encoding.
        let pair = rcgen::KeyPair::generate().expect("test key generation");
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("empty SAN list")
            .self_signed(&pair)
            .expect("test certificate signing");
        let resources = ResourcePolicy::default();
        let session = CertificateSession::new(&resources);
        let parsed = session.read(cert.der()).expect("generated certificate");
        let start = cert.der().as_ptr() as usize;
        let end = start + cert.der().len();
        for bytes in [parsed.signed_bytes(), parsed.tbs().public_key().as_bytes()] {
            assert!((start..end).contains(&(bytes.as_ptr() as usize)));
            assert!(bytes.as_ptr() as usize + bytes.len() <= end);
        }
    }

    #[test]
    fn issuer_edge_cannot_reset_exhausted_certificate_work() {
        // Candidate signature checks must retain the caller's spent account.
        let pair = rcgen::KeyPair::generate().expect("test key generation");
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("empty SAN list")
            .self_signed(&pair)
            .expect("test certificate signing");
        let resources = ResourcePolicy {
            max_x509_work: 0,
            ..ResourcePolicy::default()
        };
        let session = CertificateSession::new(&resources);
        let result = super::super::x509::certificate_signature_matches_with_provider(
            cert.der(),
            cert.der(),
            crate::provider::default_provider(),
            None,
            &session,
        );
        assert!(session.read(cert.der()).is_err());
        assert!(matches!(result, Err(X509ChainError::Policy(_))));
    }

    #[test]
    fn completed_candidate_does_not_mask_path_resource_exhaustion() {
        // A selected prefix cannot turn exhausted continuation work into success.
        let pair = rcgen::KeyPair::generate().expect("test key generation");
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("empty SAN list")
            .self_signed(&pair)
            .expect("test certificate signing");
        let info = super::super::parse::X509DataInfo {
            certificates: vec![cert.der().to_vec()],
            parsed_certificates: vec![
                super::super::parse::parse_x509_certificate(cert.der())
                    .expect("generated certificate metadata"),
            ],
            ..Default::default()
        };
        let resources = ResourcePolicy {
            max_x509_work: 0,
            ..ResourcePolicy::default()
        };
        let session = CertificateSession::new(&resources);
        let result = super::super::parse::build_x509_certificate_paths_to_selector_targets(
            &info,
            0,
            &[0],
            super::super::parse::X509PathBounds {
                max_depth: 2,
                max_candidate_paths: 2,
            },
            crate::provider::default_provider(),
            None,
            &session,
        );
        assert!(matches!(
            result,
            Err(super::super::parse::X509ChainBuildError::Policy(_))
        ));
    }

    #[test]
    fn shared_certificate_verifier_uses_exact_source_ranges() {
        // The provider receives original TBS and SPKI bytes; corruption remains a No.
        let pair = rcgen::KeyPair::generate().expect("test key generation");
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("empty SAN list")
            .self_signed(&pair)
            .expect("test certificate signing");
        let session = CertificateSession::new(&ResourcePolicy::default());
        let parsed = session.read(cert.der()).expect("generated certificate");
        let verifier = ProviderVerifier {
            provider: crate::provider::default_provider(),
            allowed: None,
            edges: None,
        };
        assert_eq!(
            verifier
                .verify(
                    &parsed.tbs().signature(),
                    EffectiveKey::standing(parsed.tbs().public_key()),
                    parsed.signed_bytes(),
                    parsed.signature_value(),
                    session.memory()
                )
                .expect("signature execution succeeds"),
            Verified::Yes
        );
        let mut altered = parsed.signed_bytes().to_vec();
        *altered.last_mut().expect("nonempty signed bytes") ^= 1;
        assert_eq!(
            verifier
                .verify(
                    &parsed.tbs().signature(),
                    EffectiveKey::standing(parsed.tbs().public_key()),
                    &altered,
                    parsed.signature_value(),
                    session.memory()
                )
                .expect("corrupt signature execution succeeds"),
            Verified::No
        );
    }

    #[test]
    fn a_kept_signature_answer_serves_only_the_same_edge_and_provider() {
        // An answer is reused only for the provider that gave it and the exact
        // algorithm, signed bytes, signature and issuer key; any difference
        // verifies again, so a provider switch or an altered certificate never
        // inherits another edge's verdict.
        use crate::provider::X509SignatureAlgorithm;
        use crate::xmldsig::DigestAlgorithm;
        let session = CertificateSession::new(&ResourcePolicy::default());
        let edges = session.edges();
        let algorithm = X509SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
        let (signed, signature, spki) = (&b"tbs"[..], &b"sig"[..], &b"spki"[..]);
        edges.record(1, algorithm, signed, signature, spki, true);
        let lookup = |provider, algorithm, signed, signature, spki| {
            edges
                .lookup(provider, algorithm, signed, signature, spki)
                .expect("funded comparison")
        };
        assert_eq!(lookup(1, algorithm, signed, signature, spki), Some(true));
        assert_eq!(lookup(2, algorithm, signed, signature, spki), None);
        let other = X509SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha384);
        assert_eq!(lookup(1, other, signed, signature, spki), None);
        assert_eq!(lookup(1, algorithm, b"tbt", signature, spki), None);
        assert_eq!(lookup(1, algorithm, signed, b"sih", spki), None);
        assert_eq!(lookup(1, algorithm, signed, signature, b"spkj"), None);
        // A rejected signature is kept as rejected, not as missing.
        edges.record(1, algorithm, b"bad", signature, spki, false);
        assert_eq!(lookup(1, algorithm, b"bad", signature, spki), Some(false));
    }

    #[test]
    fn published_scoped_verifier_preserves_both_current_work_ceilings() {
        // Actual registry Verify<Execution>, not Verify<Memory>: either the
        // caller's local ceiling or aggregate account can refuse before crypto.
        let pair = rcgen::KeyPair::generate().expect("generate scoped verifier test key");
        let certificate = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("valid scoped verifier certificate parameters")
            .self_signed(&pair)
            .expect("sign scoped verifier test certificate");
        let source = CertificateSession::new(&ResourcePolicy::default());
        let certificate = source
            .read(certificate.der())
            .expect("read original certificate");
        let verifier = ProviderVerifier {
            provider: crate::provider::default_provider(),
            allowed: None,
            edges: None,
        };
        for (local, aggregate) in [(0, 100_000), (100_000, 0), (100_000, 100_000)] {
            let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 20, aggregate)));
            let operation = Parser::new(
                Encoding::Der,
                Limits {
                    max_work: local,
                    ..Limits::default()
                },
                memory,
            );
            let reader = operation.read(&[], 0).expect("create current execution");
            let result = verifier.verify(
                &certificate.tbs().signature(),
                EffectiveKey::standing(certificate.tbs().public_key()),
                certificate.signed_bytes(),
                certificate.signature_value(),
                &reader.execution(),
            );
            if local == 0 || aggregate == 0 {
                assert!(
                    matches!(result, Err(X509ChainError::Processing(error)) if error == structured_pkix::Error::resource(MemoryError::WorkExceeded, "certificate.signature", 0))
                );
            } else {
                assert_eq!(result.expect("funded verification succeeds"), Verified::Yes);
            }
        }
    }

    /// A self-issued DSA-SHA1 certificate whose DSA key omits its parameters.
    fn parameterless_dsa_certificate() -> Vec<u8> {
        use der::{Decode as _, Encode as _};
        let pair = rcgen::KeyPair::generate().expect("test key");
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("test parameters")
            .self_signed(&pair)
            .expect("test certificate");
        let source = x509_cert::Certificate::from_der(cert.der()).expect("test schema");
        let tbs = source.tbs_certificate();
        let algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
            oid: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10040.4.3"),
            parameters: None,
        };
        let key = x509_cert::SubjectPublicKeyInfo {
            algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
                oid: dsa::OID,
                parameters: None,
            },
            subject_public_key: der::asn1::BitString::from_bytes(&[2, 1, 1]).expect("DSA integer"),
        };
        let mut body = Vec::new();
        for field in [
            tbs.serial_number().to_der(),
            algorithm.to_der(),
            tbs.issuer().to_der(),
            tbs.validity().to_der(),
            tbs.subject().to_der(),
            key.to_der(),
        ] {
            body.extend(field.expect("test TBS field"));
        }
        let tbs = der::asn1::Any::new(der::Tag::Sequence, body).expect("TBS sequence");
        let mut body = tbs.to_der().expect("test TBS");
        body.extend(algorithm.to_der().expect("test outer algorithm"));
        body.extend(source.signature().to_der().expect("test signature"));
        der::asn1::Any::new(der::Tag::Sequence, body)
            .expect("certificate sequence")
            .to_der()
            .expect("test encoding")
    }

    #[test]
    fn a_revocation_signature_obeys_the_key_strength_policy() {
        // A configured OCSP responder has no certificate path, so this check is
        // the only one that reads its key: a weak key must not sign status.
        let bytes = pem::parse(include_bytes!("../../tests/fixtures/keys/cacert.pem"))
            .expect("CA certificate PEM")
            .into_contents();
        let session = CertificateSession::new(&ResourcePolicy::default());
        let parsed = session.read(&bytes).expect("RSA certificate");
        let mut trust = crate::policy::KeyTrustPolicy::default();
        trust.rsa_keys.minimum_modulus_bits = 8192;
        let verifier = RevocationVerifier::new(
            crate::provider::default_provider(),
            &trust,
            CertificateSession::new(&ResourcePolicy::default()),
        );
        let result = structured_pkix::path::Verify::verify(
            &verifier,
            &parsed.tbs().signature(),
            EffectiveKey::standing(parsed.tbs().public_key()),
            parsed.signed_bytes(),
            parsed.signature_value(),
            session.memory(),
        );
        assert!(
            matches!(result, Err(X509ChainError::KeyPolicy { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn discovery_defers_a_dsa_key_whose_parameters_need_inheritance() {
        // RFC 5280 6.1.4(e) cannot be evaluated from this isolated pool edge.
        // Missing parameters are not a proved bad signature; path validation
        // must get a chance to supply the effective key before the provider.
        // https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.4
        let bytes = parameterless_dsa_certificate();
        let session = CertificateSession::new(&ResourcePolicy::default());
        let parsed = session.read(&bytes).expect("DSA certificate");
        let verifier = ProviderVerifier {
            provider: crate::provider::default_provider(),
            allowed: None,
            edges: None,
        };
        let checked = core::cell::Cell::new(false);
        let result = verifier.verify_with_key_check(
            &parsed.tbs().signature(),
            EffectiveKey::standing(parsed.tbs().public_key()),
            parsed.signed_bytes(),
            parsed.signature_value(),
            session.memory(),
            |_| {
                checked.set(true);
                Ok(())
            },
        );
        assert!(matches!(result, Ok(Verified::Unsupported)), "{result:?}");
        assert!(
            !checked.get(),
            "no strength/provider check of an incomplete key"
        );
        let mut other_bytes = bytes.clone();
        *other_bytes.last_mut().expect("signature bytes") ^= 1;
        let info = super::super::parse::X509DataInfo {
            parsed_certificates: vec![
                session.metadata(&bytes).expect("leaf metadata"),
                session.metadata(&other_bytes).expect("issuer metadata"),
            ],
            certificates: vec![bytes.clone(), other_bytes.clone()],
            ..Default::default()
        };
        let paths = super::super::parse::build_x509_certificate_paths_to_selector_targets(
            &info,
            0,
            &[1],
            super::super::parse::X509PathBounds {
                max_depth: 2,
                max_candidate_paths: 4,
            },
            crate::provider::default_provider(),
            None,
            &session,
        )
        .expect("deferred edge remains a prospective path");
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], [0, 1]);
        let anchor = session.read(&other_bytes).expect("candidate anchor");
        let anchors = [other_bytes.clone()];
        let options = super::super::x509::X509ChainOptions {
            utc_facts: None,
            trusted_certs: &anchors,
            verification_time:
                crate::policy::instant_from_system_time(std::time::SystemTime::now())
                    .expect("representable test time"),
            max_chain_depth: 2,
            check_crls: false,
            allowed_extended_key_usages: None,
            rsa_keys: crate::policy::RsaKeyPolicy::default(),
            dsa_keys: crate::policy::DsaKeyPolicy::default(),
            certificate_signature_algorithms: None,
            validity_model: crate::policy::CertificateValidityModel::Shell,
            crl_issuer_anchor: crate::policy::CrlIssuerAnchor::SameAsTarget,
        };
        let validation = validate_supplied_path(
            &[&parsed],
            &anchor,
            &options,
            crate::provider::default_provider(),
            &session,
        );
        assert!(
            matches!(validation, Err(X509ChainError::UnsupportedSignature(0))),
            "a deferred edge is never authenticated: {validation:?}"
        );
    }

    #[test]
    fn public_key_info_parser_enforces_certificate_workspace_policy() {
        // XML ingestion must not turn resource exhaustion into malformed DER.
        let pair = rcgen::KeyPair::generate().expect("test key generation");
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("empty SAN list")
            .self_signed(&pair)
            .expect("test certificate signing");
        let encoded = crate::base64::encode(cert.der());
        let xml = format!(
            "<KeyInfo xmlns='http://www.w3.org/2000/09/xmldsig#'><X509Data><X509Certificate>{encoded}</X509Certificate></X509Data></KeyInfo>"
        );
        let document = crate::xml::dom::Document::parse(&xml).expect("generated XML");
        let resources = ResourcePolicy {
            max_x509_workspace_bytes: 0,
            ..ResourcePolicy::default()
        };
        let mut session = super::super::parse::KeyInfoParsingSession::new(&resources)
            .expect("valid resource policy");
        assert!(matches!(
            session.parse(document.root_element()),
            Err(super::super::ParseError::Policy(
                PolicyViolation::ResourceLimitExceeded {
                    resource: resource_name::X509_WORKSPACE_BYTES,
                    maximum: 0
                }
            ))
        ));
    }
}
