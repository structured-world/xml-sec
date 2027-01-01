//! The ETSI EN 319 102-1 V1.4.1 decision on one signature.
//!
//! This module projects what one verified session established about a
//! signature into the facts of `structured_ltv::validation`, whose basic
//! (§5.3), with-time (§5.5) and long-term (§5.6) processes decide. No
//! signature, digest or path is judged by a second algorithm here.

mod catalogue;
mod chains;
#[cfg(test)]
#[path = "../tests/support/issued.rs"]
mod issued;
mod long_term;
mod material;
mod policy;
mod reading;
mod signer;
mod stamps;

use alloc::boxed::Box;

use crate::basic::{ValidationError, enclosing_counter};
use crate::fault::{is_unbound_counter, is_undecodable};
use crate::level::{ConfiguredResponder, External, Inputs, OwnCheck, read_certificates};
use crate::tokens::END_OF_TIME;
use crate::{
    AuthorityAccuracy, Document, Error, Requirements as Level, TimestampRole, accuracy, path,
};
use catalogue::{Catalogue, Distinct, Placed, distinct, position};
use chains::{Evidence, PathFacts, path_facts};
use long_term::{LongTerm, past};
use material::{
    SignatureMaterials, Suite, reference_state, signature_materials, signed_objects, suite_of,
    value_state,
};
use reading::{
    Carried, Signed, Sources, Timestamps, Values, Withheld, declares_signed_properties, leave_out,
};
use signer::{Candidates, Identified, Search};
use stamps::{Stamps, TokenScope};
use structured_asn1::memory::{Memory, OwnedVec, Work};
use structured_asn1::{Parser, Reader};
use structured_ltv::pki::status::Status;
use structured_ltv::validation::long_term::{Decision, Stage};
use structured_ltv::validation::{
    Anchor as Recognized, Chain, Changes, Context, Element, Elements, Facts, Format, Material,
    Order, Outcome, Path, Reference, Requirements, Signer, SubIndication, Time,
};
use structured_pkix::Certificate;
use structured_pkix::crl::CertificateList;
use structured_pkix::ocsp::BasicResponse;
use structured_pkix::path::Anchor;
use structured_pkix::temporal::{Instant, LeapTable};
use structured_xades::container::Syntax;
use structured_xades::counter::Binding;
use structured_xades::timestamp::{TokenProfile, TokenView};
use structured_xades::xml::{Access, Xml as _};
use xml_sec::document::{DocumentIdentity, NodeIdentity};
use xml_sec::policy::TimestampTokenEncoding;
use xml_sec::xmldsig::{DsigError, DsigStatus, FailureReason, VerifiedSession, VerifyResult};

pub(crate) use catalogue::is_same;
pub use chains::ChainRejection;
pub(crate) use chains::refuses_chain;
use policy::Rules;
pub use policy::{AlgorithmConstraints, ValidationConstraints, ValidationPolicy};
pub use stamps::{TokenDecision, TokenFault};

/// A trust anchor and what the caller's trust scheme says about it. Nothing
/// here is inferred from the document or from another anchor.
#[derive(Clone, Copy)]
pub struct TrustedAnchor<'a> {
    /// Its DER certificate.
    pub certificate: &'a [u8],
    /// Whether the scheme recognizes it at the validation time, which decides,
    /// and over the signature's interval, which is reported.
    pub recognition: Recognized,
    /// Whether it is recognized for past certificate validation (§5.6.2.1).
    pub recognized_in_past: bool,
    /// The instant after which a path to it proves nothing, if the scheme
    /// names one.
    pub sunset: Option<Instant>,
}

/// What one decision takes as true from the caller, and the evidence the
/// caller obtained. What is required of a signature is the
/// [`ValidationPolicy`].
#[derive(Clone, Copy)]
pub struct Conditions<'a> {
    /// The current time of the validation.
    pub now: Instant,
    /// Caller-authenticated UTC facts with explicit coverage.
    pub utc: &'a LeapTable<'a>,
    /// The trust anchors.
    pub anchors: &'a [TrustedAnchor<'a>],
    /// Further DER certificates a path may use, beyond the document's.
    pub certificates: &'a [&'a [u8]],
    /// Policy accuracy of the authorities whose tokens omit the field.
    pub accuracies: &'a [AuthorityAccuracy<'a>],
    /// OCSP responders the caller trusts for one issuer's certificates.
    pub responders: &'a [ConfiguredResponder<'a>],
    /// DER CRLs the caller obtained itself.
    pub crls: &'a [&'a [u8]],
    /// DER `OCSPResponse` values the caller obtained itself.
    pub responses: &'a [&'a [u8]],
}

/// One prospective chain of the signer.
#[derive(Debug, Clone, Copy)]
pub struct ChainDecision<'a> {
    anchor: usize,
    chain: Chain,
    rejection: Option<ChainRejection>,
    authorities: &'a [Status],
    certificates: &'a [&'a [u8]],
    checked_at: Option<Instant>,
}

impl<'a> ChainDecision<'a> {
    /// The position of its anchor among [`Conditions::anchors`].
    #[must_use]
    pub fn anchor(&self) -> usize {
        self.anchor
    }

    /// What path validation said.
    #[must_use]
    pub fn chain(&self) -> Chain {
        self.chain
    }

    /// Why it was not accepted, when it was not.
    #[must_use]
    pub fn rejection(&self) -> Option<ChainRejection> {
        self.rejection
    }

    /// The revocation status of each authority between anchor and signer.
    #[must_use]
    pub fn authorities(&self) -> &'a [Status] {
        self.authorities
    }

    /// Its DER certificates, the signer first and the anchor last; one for a
    /// signer that is itself an anchor.
    #[must_use]
    pub fn certificates(&self) -> &'a [&'a [u8]] {
        self.certificates
    }

    /// The instant path validation was run at: the one nearest to
    /// [`Conditions::now`] at which all its certificates below the anchor are
    /// valid. None when there is no such instant.
    #[must_use]
    pub fn checked_at(&self) -> Option<Instant> {
        self.checked_at
    }
}

/// The decision on one signature with the facts it rests on.
#[derive(Clone, Copy)]
pub struct SignatureDecision<'a> {
    decision: Decision,
    stage: Option<Stage>,
    current: Option<Outcome>,
    best_signature_time: Option<Instant>,
    claimed_time: Option<Instant>,
    syntax: Option<Syntax>,
    signer: Option<&'a Certificate<'a>>,
    signer_status: Option<Status>,
    countersigns: Option<bool>,
    chains: &'a [ChainDecision<'a>],
    tokens: &'a [TokenDecision],
    token_faults: &'a [TokenFault],
    unsupported_timestamps: &'a [NodeIdentity],
    unread_timestamps: &'a [TimestampRole],
    truncated: bool,
    unread: Option<&'a ValidationError>,
}

impl<'a> SignatureDecision<'a> {
    /// The conclusion of the process for signatures with long-term
    /// availability (§5.6.3), which equals the current one when nothing in
    /// the signature proves an earlier time.
    #[must_use]
    pub fn decision(&self) -> Decision {
        self.decision
    }

    /// The stage of the long-term process that decided; none when the signer
    /// was not identified or the policy refused a reference before it began.
    #[must_use]
    pub fn stage(&self) -> Option<Stage> {
        self.stage
    }

    /// The outcome at the current time (§5.5), with its independent axes.
    #[must_use]
    pub fn current(&self) -> Option<Outcome> {
        self.current
    }

    /// The earliest instant the signature is proven to have existed at, which
    /// is [`Conditions::now`] when nothing proves an earlier one.
    #[must_use]
    pub fn best_signature_time(&self) -> Option<Instant> {
        self.best_signature_time
    }

    /// The signed claim of the signing time. It proves nothing.
    #[must_use]
    pub fn claimed_time(&self) -> Option<Instant> {
        self.claimed_time
    }

    /// The syntax its signed properties were read in; none when it has none or
    /// they were not read. The baseline levels describe
    /// [`Syntax::En319132`] alone.
    #[must_use]
    pub fn syntax(&self) -> Option<Syntax> {
        self.syntax
    }

    /// The signing certificate, DER.
    #[must_use]
    pub fn signer(&self) -> Option<&'a [u8]> {
        self.signer.map(Certificate::as_bytes)
    }

    /// The signing certificate's own revocation status, by the sources the
    /// chain decided on authorizes: another chain may read it differently.
    /// None without a chain.
    #[must_use]
    pub fn signer_status(&self) -> Option<Status> {
        self.signer_status
    }

    /// For a countersignature, whether it signs the embedding signature's
    /// value (EN 319 132-1 V1.3.1 §5.2.7.2).
    #[must_use]
    pub fn countersigns(&self) -> Option<bool> {
        self.countersigns
    }

    /// Every prospective chain of the signer.
    #[must_use]
    pub fn chains(&self) -> &'a [ChainDecision<'a>] {
        self.chains
    }

    /// Every timestamp token of the signature's own properties, in the order
    /// the format reads them.
    #[must_use]
    pub fn tokens(&self) -> &'a [TokenDecision] {
        self.tokens
    }

    /// The original causes of tokens rejected because the token, or what its
    /// property stamps, does not read or uses what the policy refuses.
    #[must_use]
    pub fn token_faults(&self) -> &'a [TokenFault] {
        self.token_faults
    }

    /// Timestamp properties over references that were not looked at and are
    /// not among [`Self::tokens`]: they use the names of ETSI TS 101 903 in an
    /// EN 319 132-1 signature, and the policy does not admit those or the
    /// signature uses both kinds.
    #[must_use]
    pub fn unsupported_timestamps(&self) -> &'a [NodeIdentity] {
        self.unsupported_timestamps
    }

    /// What each timestamp token that is not among [`Self::tokens`] because it
    /// does not read stamps, in the order of the format; [`Self::unread`] has
    /// the first cause. Before ETSI TS 101 903 V1.3.2 a readable token over
    /// the property of such a one is here too: its input is not known.
    #[must_use]
    pub fn unread_timestamps(&self) -> &'a [TimestampRole] {
        self.unread_timestamps
    }

    /// Whether a bound of the policy stopped a path search, that for the
    /// parameters a signer's key inherits included. A conclusion other than a
    /// passed one is then not final: another chain, or another signer, may
    /// exist.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Why the qualifying properties, their timestamp tokens or one of the
    /// values either embeds could not be read, the first cause where several
    /// could not. The decision rests on everything else.
    #[must_use]
    pub fn unread(&self) -> Option<&'a ValidationError> {
        self.unread
    }
}

impl PathFacts<'_> {
    /// The signer as the shared process reads it.
    fn signer(&self) -> Signer {
        Signer {
            not_before: self.validity.not_before,
            not_after: self.validity.not_after,
        }
    }

    /// These chains as the shared process reads them.
    fn views(
        &self,
        anchors: &[TrustedAnchor<'_>],
        memory: &Memory,
    ) -> Result<OwnedVec<Path<'_>>, Error> {
        let mut views = memory.vector();
        for chain in &self.chains {
            views.try_push(Path {
                chain: chain.chain,
                anchor: anchors[chain.route.anchor].recognition,
                signer_revocation: chain.signer_status,
                expiry_evidence: chain.expiry_evidence,
                authorities: &chain.statuses,
                materials: &chain.materials,
                revocation_issuers: &chain.issuers,
                revocation_retry: chain.retry.map(|retry| retry.when),
            })?;
        }
        Ok(views.into_owned())
    }

    /// These chains as the caller reads them.
    fn decisions(&self, memory: &Memory) -> Result<OwnedVec<ChainDecision<'_>>, Error> {
        let mut decisions = memory.vector();
        for chain in &self.chains {
            decisions.try_push(ChainDecision {
                anchor: chain.route.anchor,
                chain: chain.chain,
                rejection: chain.rejection,
                authorities: &chain.statuses,
                certificates: &chain.route.certificates,
                checked_at: chain.route.checked_at,
            })?;
        }
        Ok(decisions.into_owned())
    }
}

/// Decide `signature` by the validation processes of ETSI EN 319 102-1
/// V1.4.1 under `policy`, given `conditions`.
///
/// The session must have been verified under
/// [`ValidationPolicy::verification`]: algorithms, keys, paths, vocabularies
/// and resource limits come from that one policy.
///
/// The session must have checked the signature's value and references; its
/// key need not have been established by a path, since every path of the
/// signer and of each timestamp authority is judged here, at
/// [`Conditions::now`]. A failed value or reference is part of the decision,
/// not an error. The objects of a signed `Manifest` count as signed objects
/// where the session's policy has Manifests processed.
///
/// The properties are read in whichever vocabulary they use among those the
/// session's `XadesSyntax` admits. A signature without `XAdES` properties is
/// decided on its `KeyInfo` certificates and `conditions` alone. One whose
/// signed properties are not read, because they are malformed or in a
/// vocabulary the policy does not admit, is looked at the same way but never
/// passes: what it signs about its certificate is unknown, and `KeyInfo` is
/// not signed.
///
/// Nothing is fetched: only the document and `conditions` are read.
///
/// # Errors
/// Returns [`ValidationError::OtherPolicy`] for a session verified under
/// another policy, and the original cause of a check that could not complete:
/// an exhausted budget, a failing provider, or a signature whose `XMLDSig`
/// processing was refused before its value was checked.
pub fn decide<W: Work, R>(
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    policy: &ValidationPolicy,
    conditions: &Conditions<'_>,
    visitor: impl for<'a> FnOnce(&SignatureDecision<'a>) -> R,
) -> Result<R, ValidationError> {
    if !session.is_under(policy.verification()) {
        return Err(ValidationError::OtherPolicy);
    }
    policy.with_rules(|rules| decide_by(rules, session, signature, conditions, visitor))
}

/// [`decide`] by the `rules` of the policy.
fn decide_by<W: Work, R>(
    rules: &Rules<'_>,
    session: &VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
    conditions: &Conditions<'_>,
    visitor: impl for<'a> FnOnce(&SignatureDecision<'a>) -> R,
) -> Result<R, ValidationError> {
    let work = session.execution();
    path::require_member(session, signature, work)?;
    let result = checked_result(session, signature)?;
    let document = Document::new(session);
    let access = Access::new(&document, document.snapshot(), work);
    let (countersigns, enclosing) = countersigned(&document, &access, signature)?;
    let mut unread = None;
    let signed = match Signed::read(session, &access, signature) {
        Ok(signed) => signed,
        Err(error) => {
            leave_out(&mut unread, error)?;
            None
        }
    };
    let unconfirmed =
        signed.is_none() && (unread.is_some() || declares_signed_properties(&document, signature)?);
    let parser = session.certificate_parser();
    let reader = parser.read(&[], 0).map_err(ValidationError::Operation)?;
    let stated = accuracy::read(&parser, conditions.accuracies)?;
    let memory = parser.memory();
    // Properties are read only of a signature some key verified, so nothing
    // unsigned is read of another.
    let mut sources = memory.vector().into_owned();
    let mut timestamps = None;
    let mut unsupported = memory.vector().into_owned();
    if let Some(signed) = &signed {
        let (found, cause) = signed.embedded(&document, &access, &reader, memory)?;
        sources = found;
        if let Some(cause) = cause {
            unread.get_or_insert(cause);
        }
        match signed.timestamps(session, &access, &mut unsupported) {
            Ok(found) => timestamps = Some(found),
            Err(error) => leave_out(&mut unread, error)?,
        }
    }
    if let Some(enclosing) = &enclosing {
        let from = enclosing.original().parent();
        add_countersigned(&document, &access, &reader, from, &mut sources, &mut unread)?;
    }
    let values = Values::parse(&sources, &reader, memory, &mut unread)?;
    let scope = Scope {
        session,
        document: &document,
        access: &access,
        signature,
        result,
        signed: signed.as_ref(),
        unconfirmed,
        values: &values,
        unsupported: &unsupported,
        countersigns,
        enclosing: enclosing.as_ref(),
        parser: &parser,
        reader: &reader,
        stated: &stated,
        rules,
        conditions,
    };
    let Some(signed) = &signed else {
        let none = Unread {
            cause: unread.as_ref(),
            timestamps: &[],
        };
        return scope.decide(None, none, visitor);
    };
    let profile = match session.timestamp_token_encoding() {
        TimestampTokenEncoding::Declared => TokenProfile::Etsi,
        TimestampTokenEncoding::Ber => TokenProfile::Cms,
    };
    let mut visitor = Some(visitor);
    if let Some(timestamps) = &timestamps {
        let all = Unread {
            cause: unread.as_ref(),
            timestamps: &[],
        };
        match scope.decide_over(timestamps, profile, all, &mut visitor) {
            Ok(decided) => return decided,
            Err(error) => leave_out(&mut unread, error)?,
        }
    }
    scope.decide_over_rest(signed, timestamps.as_ref(), profile, unread, visitor)
}

/// What of the unsigned and signed properties the decision goes without.
#[derive(Clone, Copy)]
struct Unread<'u> {
    /// The first cause.
    cause: Option<&'u ValidationError>,
    /// What each timestamp property or token passed over stamps.
    timestamps: &'u [TimestampRole],
}

/// What one attempt without the properties and tokens passed over comes to.
enum Step<R> {
    Decided(Result<R, ValidationError>),
    /// Those to pass over in the next one.
    Withhold(Withheld),
}

/// Those of a signature's `materials` whose use can be proven to precede the
/// failure of an algorithm: those of its value. The others are the digests of
/// its references. The data they are of is no catalogued object, so once one
/// of them is not reliable at `now`, nothing is provable.
fn provable<'m>(
    materials: &'m SignatureMaterials,
    requirements: &Requirements<'_>,
    now: Instant,
) -> &'m [Material] {
    let (value, digests) = materials.all.split_at(materials.of_value);
    let reliable = |material: &Material| {
        requirements.crypto.hashes.iter().any(|rule| {
            material.hash == Some(rule.hash) && rule.until.is_none_or(|until| now < until)
        })
    };
    if digests.iter().all(reliable) {
        value
    } else {
        &[]
    }
}

/// Whether some key verified the signature value.
fn is_authenticated(result: &VerifyResult) -> bool {
    !matches!(
        result.status,
        DsigStatus::Invalid(FailureReason::SignatureMismatch | FailureReason::KeyNotFound)
    )
}

/// The verification result of `signature`, when its value was checked.
fn checked_result<'e, W: Work>(
    session: &'e VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
) -> Result<&'e VerifyResult, Error> {
    let entry = session
        .evidence()
        .signatures()
        .iter()
        .find(|entry| entry.identity() == signature)
        .ok_or(Error::UnknownSignature)?;
    path::outcome(entry)?.ok_or(Error::Verification(DsigError::InvalidRequest {
        reason: "the Signature was refused before its value was checked",
    }))
}

type BindingIn<'a, 'v, 's, 'i, W> = Binding<Document<'a, 'v, 's, 'i, W>>;

/// Whether `signature` countersigns its enclosing one, if it is a
/// countersignature, and that binding.
fn countersigned<'a, 'v, 's, 'i, W: Work>(
    document: &Document<'a, 'v, 's, 'i, W>,
    access: &Access<'_, Document<'a, 'v, 's, 'i, W>, W>,
    signature: NodeIdentity,
) -> Result<(Option<bool>, Option<BindingIn<'a, 'v, 's, 'i, W>>), ValidationError> {
    match enclosing_counter(document, access, signature) {
        Ok(enclosing) => Ok((enclosing.is_some().then_some(true), enclosing)),
        // Its format still lets the signature be verified (EN 319 102-1
        // §5.2.2.1): it is the embedding value that fails to be signed.
        Err(ValidationError::Enclosing(error)) if is_unbound_counter(&error) => {
            Ok((Some(false), None))
        }
        Err(error) => Err(error),
    }
}

/// Add to `sources` what `countersigned`, and every signature it countersigns
/// in turn, embeds: the material for a countersignature may be in the
/// containers of the signature it signs (EN 319 132-1 V1.3.1 §5.4.2 item 6
/// and §5.4.3 item 5).
fn add_countersigned<'a, 'v, 's, 'i, W: Work>(
    document: &Document<'a, 'v, 's, 'i, W>,
    access: &Access<'_, Document<'a, 'v, 's, 'i, W>, W>,
    reader: &Reader<'_>,
    mut countersigned: NodeIdentity,
    sources: &mut Sources<'a, 'v, 's, 'i, W>,
    unread: &mut Option<ValidationError>,
) -> Result<(), ValidationError> {
    let session = document.session();
    let memory = session.execution().memory();
    loop {
        match Signed::read(session, access, countersigned) {
            Ok(Some(signed)) => {
                let (found, cause) = signed.embedded(document, access, reader, memory)?;
                for material in found {
                    sources.try_push(material).map_err(Error::from)?;
                }
                if let Some(cause) = cause {
                    unread.get_or_insert(cause);
                }
            }
            Ok(None) => {}
            Err(error) => leave_out(unread, error)?,
        }
        match enclosing_counter(document, access, countersigned) {
            Ok(Some(next)) => countersigned = next.original().parent(),
            Ok(None) => return Ok(()),
            Err(error) => return leave_out(unread, error),
        }
    }
}

type Tokens<'t> = TokenView<'t, NodeIdentity, DocumentIdentity, u64>;

/// The timestamp properties of the signature and their tokens, frozen.
struct Pools<'p, 't, 'a, 'v, 's, 'i, W: Work> {
    operation: &'p Reader<'t>,
    tokens: &'p Tokens<'t>,
    timestamps: &'p Timestamps<'p, 'a, 'v, 's, 'i, W>,
}

/// One signature and everything the decision reads about it.
struct Scope<'c, 'a, 'v, 's, 'i, W: Work> {
    session: &'c VerifiedSession<'v, 's, 'i, W>,
    document: &'c Document<'a, 'v, 's, 'i, W>,
    access: &'c Access<'c, Document<'a, 'v, 's, 'i, W>, W>,
    signature: NodeIdentity,
    result: &'c VerifyResult,
    signed: Option<&'c Signed<'a, 'v, 's, 'i, W>>,
    /// Whether it signs properties that are not read, so that its signer is
    /// known from the unsigned `KeyInfo` only.
    unconfirmed: bool,
    /// What its unsigned properties embed.
    values: &'c Values<'c>,
    /// Its timestamps in names that are not read.
    unsupported: &'c [NodeIdentity],
    countersigns: Option<bool>,
    enclosing: Option<&'c BindingIn<'a, 'v, 's, 'i, W>>,
    parser: &'c Parser,
    reader: &'c Reader<'c>,
    stated: &'c [accuracy::Stated<'c>],
    rules: &'c Rules<'c>,
    conditions: &'c Conditions<'c>,
}

type Certificates<'d> = Distinct<&'d Certificate<'d>>;

/// The caller's own certificates.
struct Supplied<'c> {
    /// Those that may be the signer of a token: finding it checks the token's
    /// signature only, so the anchors, which come first, are among them.
    named: OwnedVec<Certificate<'c>>,
    anchors: usize,
    /// The configured responders.
    configured: OwnedVec<Certificate<'c>>,
}

impl<'c> Supplied<'c> {
    fn anchors(&self) -> &[Certificate<'c>] {
        &self.named[..self.anchors]
    }
}

impl<'c, 'a, 'v, 's, 'i, W: Work> Scope<'c, 'a, 'v, 's, 'i, W> {
    /// Every certificate the signature, its tokens and its validation data
    /// carry or the caller supplies, with the element carrying each.
    fn certificates<'d>(
        &self,
        tokens: Option<&'d Tokens<'d>>,
        key_info: &'d [(NodeIdentity, Certificate<'d>)],
        supplied: [&'d [Certificate<'d>]; 2],
        basic: &'d [Placed<'d, &'d BasicResponse<'d>>],
    ) -> Result<Certificates<'d>, Error>
    where
        'c: 'd,
    {
        let memory = self.parser.memory();
        let mut placed = memory.vector();
        let mut add = |value: &'d Certificate<'d>, place| {
            placed.try_push(Placed {
                bytes: value.as_bytes(),
                value,
                place,
            })
        };
        for (node, certificate) in key_info.iter().chain(&self.values.certificates) {
            add(certificate, Some(*node))?;
        }
        if let Some(tokens) = tokens {
            for (source, reading) in tokens.sources().iter().zip(tokens.readings()) {
                for certificate in reading.token().message().certificates() {
                    add(certificate, Some(source.location().node))?;
                }
            }
        }
        // A delegated responder's certificate may travel only inside its
        // response (RFC 6960 §4.2.2.2).
        for response in basic {
            for certificate in response.value.certificates() {
                add(certificate, response.place)?;
            }
        }
        for certificate in supplied.into_iter().flatten() {
            add(certificate, None)?;
        }
        distinct(&placed, memory)
    }

    /// Decide over the tokens of `timestamps`. The outer error is that of a
    /// pool that did not open, which leaves `visitor` in place.
    fn decide_over<R, V: for<'d> FnOnce(&SignatureDecision<'d>) -> R>(
        &self,
        timestamps: &Timestamps<'_, 'a, 'v, 's, 'i, W>,
        profile: TokenProfile,
        unread: Unread<'_>,
        visitor: &mut Option<V>,
    ) -> Result<Result<R, ValidationError>, ValidationError> {
        let decided =
            timestamps.with_tokens(self.document, self.reader, profile, |operation, tokens| {
                let pools = Pools {
                    operation,
                    tokens: &tokens,
                    timestamps,
                };
                let visitor = visitor.take()?;
                Some(self.decide(Some(&pools), unread, visitor))
            })?;
        Ok(decided.unwrap_or_else(|| Err(Error::Changed.into())))
    }

    /// Decide over what is left without the properties and tokens that do not
    /// read: one of them says nothing of the others, and keeps all from being
    /// read together. `timestamps` are the properties, where they do read.
    fn decide_over_rest<R, V: for<'d> FnOnce(&SignatureDecision<'d>) -> R>(
        &self,
        signed: &Signed<'a, 'v, 's, 'i, W>,
        timestamps: Option<&Timestamps<'_, 'a, 'v, 's, 'i, W>>,
        profile: TokenProfile,
        mut unread: Option<ValidationError>,
        mut visitor: Option<V>,
    ) -> Result<R, ValidationError> {
        let memory = self.parser.memory();
        let none = memory.vector().into_owned();
        // Whether the tokens that are left were looked at one by one.
        let mut is_scanned = timestamps.is_some();
        let mut withheld = match timestamps {
            Some(timestamps) => {
                timestamps.unreadable(signed, self.document, self.reader, profile, none)
            }
            None => signed.malformed(self.document, none),
        };
        // Passing over a property can change which names are read, and those
        // read then can have faults of their own: look again until none is
        // found.
        loop {
            let Withheld { elements, roles } = match withheld {
                Ok(withheld) => withheld,
                Err(error) => {
                    leave_out(&mut unread, error)?;
                    break;
                }
            };
            let (known, was_scanned) = (elements.len(), is_scanned);
            let step = self.without(signed, elements, |document, read| {
                let (timestamps, unsupported) = match read {
                    Ok(read) => read,
                    Err(error) => {
                        leave_out(&mut unread, error)?;
                        is_scanned = false;
                        return signed.malformed(document, roles).map(Step::Withhold);
                    }
                };
                if is_scanned {
                    let rest = Unread {
                        cause: unread.as_ref(),
                        timestamps: &roles,
                    };
                    let scope = Scope {
                        unsupported,
                        ..*self
                    };
                    match scope.decide_over(timestamps, profile, rest, &mut visitor) {
                        Ok(decided) => return Ok(Step::Decided(decided)),
                        Err(error) => leave_out(&mut unread, error)?,
                    }
                }
                is_scanned = true;
                timestamps
                    .unreadable(signed, document, self.reader, profile, roles)
                    .map(Step::Withhold)
            });
            withheld = match step {
                Ok(Step::Decided(decided)) => return decided,
                Ok(Step::Withhold(found)) => {
                    let is_first_scan = is_scanned && !was_scanned;
                    if found.elements.len() == known && !is_first_scan {
                        break;
                    }
                    Ok(found)
                }
                Err(error) => Err(error),
            };
        }
        // Which of them do not read cannot be told, so none is known to.
        let roles = signed.stamped(self.document, self.unsupported, memory)?;
        let none = Unread {
            cause: unread.as_ref(),
            timestamps: &roles,
        };
        let visitor = visitor.ok_or(Error::Changed)?;
        self.decide(None, none, visitor)
    }

    /// Run `visitor` over the timestamp properties of `signed` as they read
    /// without `elements`, and those then in names that are not read: which
    /// names are depends on what is left. It is given the error where they do
    /// not read.
    fn without<R>(
        &self,
        signed: &Signed<'a, 'v, 's, 'i, W>,
        elements: OwnedVec<NodeIdentity>,
        visitor: impl FnOnce(
            &Document<'a, 'v, 's, 'i, W>,
            Result<(&Timestamps<'_, 'a, 'v, 's, 'i, W>, &[NodeIdentity]), ValidationError>,
        ) -> Result<R, ValidationError>,
    ) -> Result<R, ValidationError> {
        let session = self.document.session();
        let document = Document::without(session, elements);
        let access = Access::new(&document, document.snapshot(), session.execution());
        // The historical readers list the properties with the signed ones.
        let again = match signed {
            Signed::Current { .. } => None,
            Signed::Historical(_) => match Signed::read(session, &access, self.signature) {
                Ok(again) => Some(again.ok_or(Error::Changed)?),
                Err(error) => return visitor(&document, Err(error)),
            },
        };
        let signed = again.as_ref().unwrap_or(signed);
        let mut unsupported = self.parser.memory().vector().into_owned();
        match signed.timestamps(session, &access, &mut unsupported) {
            Ok(timestamps) => visitor(&document, Ok((&timestamps, &unsupported))),
            Err(error) => visitor(&document, Err(error)),
        }
    }

    /// The values named `local` in the `X509Data` of the signature's
    /// `KeyInfo`, decoded; one that does not decode states nothing.
    fn x509_data(&self, local: &str) -> Result<OwnedVec<(NodeIdentity, OwnedVec<u8>)>, Error> {
        let memory = self.parser.memory();
        let (session, signature) = (self.session, self.signature);
        let mut decoded = memory.vector();
        path::each_x509_data_value(
            session,
            signature,
            local,
            memory,
            |node, bytes| match bytes {
                Ok(bytes) => Ok(decoded.try_push((node, bytes))?),
                Err(error) if is_undecodable(&error) => Ok(()),
                Err(error) => Err(error),
            },
        )?;
        Ok(decoded.into_owned())
    }

    /// Those of `encoded` that `read` accepts, each at its place.
    fn readable<'b, T>(
        &self,
        encoded: &'b [(NodeIdentity, OwnedVec<u8>)],
        read: impl Fn(&'b [u8]) -> Result<T, structured_pkix::Error>,
    ) -> Result<OwnedVec<(NodeIdentity, T)>, Error> {
        let mut values = self.parser.memory().vector();
        for (node, bytes) in encoded {
            if let Some(value) = material::readable(read(bytes))? {
                values.try_push((*node, value))?;
            }
        }
        Ok(values.into_owned())
    }

    /// Decide over `pools`, or over the signature alone without them.
    fn decide<R>(
        &self,
        pools: Option<&Pools<'_, '_, 'a, 'v, 's, 'i, W>>,
        unread: Unread<'_>,
        visitor: impl for<'d> FnOnce(&SignatureDecision<'d>) -> R,
    ) -> Result<R, ValidationError> {
        let memory = self.parser.memory();
        let conditions = self.conditions;
        let encoded = [
            self.x509_data("X509Certificate")?,
            self.x509_data("X509CRL")?,
        ];
        // A KeyInfo value that is no certificate identifies nobody.
        let key_info = self.readable(&encoded[0], |der| Certificate::read(self.parser, der, 0))?;
        let own_lists = self.readable(&encoded[1], |der| {
            CertificateList::read(self.parser, der, 0)
        })?;
        let supplied = self.supplied()?;
        let (anchors, configured) = (supplied.anchors(), &supplied.configured);
        let supplied_parent = self
            .parser
            .read(&[], 0)
            .map_err(ValidationError::Operation)?;
        let external = External::read(self.parser, &self.inputs(), &supplied_parent)?;
        let mut lost = None;
        let carried = match pools {
            Some(pools) => Carried::read(pools.tokens, pools.operation, memory, &mut lost)?,
            None => Carried::none(memory),
        };
        let unread = Unread {
            cause: unread.cause.or(lost.as_ref()),
            ..unread
        };
        let token_view = pools.map(|pools| pools.tokens);
        let (lists, basic) = self.status_sources(&own_lists, &carried, &external)?;
        let named = [&*supplied.named, configured];
        let certificates = self.certificates(token_view, &key_info, named, &basic)?;
        let responses = distinct(&basic, memory)?;
        let mut offered = memory.vector();
        for anchor in anchors {
            offered
                .try_push(Anchor::from_certificate(anchor))
                .map_err(Error::from)?;
        }
        let mut pool = memory.vector();
        for certificate in certificates.values.iter().copied() {
            let anchor = position(certificate, anchors, memory).map_err(Error::from)?;
            if anchor.is_none() {
                pool.try_push(certificate).map_err(Error::from)?;
            }
        }
        let evidence = Evidence {
            pool: &pool,
            anchors,
            offered: &offered,
            lists: &lists.values,
            responses: &responses.values,
            supplied: (&lists.supplied, &responses.supplied),
            responders: conditions.responders,
            configured,
            utc: conditions.utc,
            max_freshness_seconds: self.rules.max_freshness_seconds,
            admitted_methods: self.rules.certificate_methods(),
            now: conditions.now,
            memory,
        };
        let tokens = pools.map_or(0, |pools| pools.tokens.sources().len());
        let catalogue = Catalogue::new(tokens, &certificates, &lists, &responses, memory)?;
        let mut own = memory.vector();
        for (_, certificate) in &key_info {
            own.try_push(certificate).map_err(Error::from)?;
        }
        let signer = signer::identify(
            self.document,
            self.signature,
            self.signed,
            &Candidates {
                known: &certificates.values,
                key_info: &own,
            },
            &self.result.status,
            &evidence,
        )?;
        let stamps = match pools {
            Some(pools) => {
                let named = (&*supplied.named, &supplied_parent);
                self.stamps(pools, &key_info, named, &evidence, &catalogue)?
            }
            None => Stamps::none(memory),
        };
        self.conclude(signer, stamps, &evidence, &catalogue, unread, visitor)
    }

    /// Check every timestamp token of the signature's own properties.
    fn stamps<'d>(
        &self,
        pools: &'d Pools<'d, 'd, 'a, 'v, 's, 'i, W>,
        key_info: &'d [(NodeIdentity, Certificate<'d>)],
        (named, named_parent): (&'d [Certificate<'d>], &'d Reader<'d>),
        evidence: &Evidence<'d>,
        catalogue: &Catalogue<'_>,
    ) -> Result<Stamps, ValidationError>
    where
        'c: 'd,
    {
        // The check reads its candidate signers under one shared parent.
        let mut der = evidence.memory.vector();
        for (_, certificate) in key_info.iter().chain(&self.values.certificates) {
            der.try_push(certificate.as_bytes()).map_err(Error::from)?;
        }
        for response in evidence.responses {
            for certificate in response.certificates() {
                der.try_push(certificate.as_bytes()).map_err(Error::from)?;
            }
        }
        let incorporated = read_certificates(self.parser, &der)?;
        TokenScope {
            access: self.access,
            timestamps: pools.timestamps,
            check: OwnCheck {
                document: self.document,
                stamped: pools.timestamps.stamped(),
                stated: self.stated,
                reader: self.reader,
                utc: self.conditions.utc,
                reference: Some(END_OF_TIME),
                tokens: pools.tokens,
                operation: pools.operation,
                supplied: [named, &incorporated],
                supplied_parent: named_parent,
            },
            cms: &self.session.cms_provider(),
            evidence,
            requirements: &self.rules.requirements,
            anchors: self.conditions.anchors,
            catalogue,
        }
        .assess()
    }

    /// The caller's own certificates, each read once.
    fn supplied(&self) -> Result<Supplied<'c>, Error> {
        let memory = self.parser.memory();
        let conditions = self.conditions;
        let (mut named, mut configured) = (memory.vector(), memory.vector());
        for anchor in conditions.anchors {
            named.try_push(anchor.certificate)?;
        }
        named.try_extend_from_slice(conditions.certificates)?;
        for entry in conditions.responders {
            configured.try_push(entry.responder)?;
        }
        Ok(Supplied {
            anchors: conditions.anchors.len(),
            named: read_certificates(self.parser, &named)?,
            configured: read_certificates(self.parser, &configured)?,
        })
    }

    /// The caller's side of the shared source reader.
    fn inputs(&self) -> Inputs<'c> {
        Inputs {
            requirements: Level::Basic,
            anchors: &[],
            certificates: self.conditions.certificates,
            utc: self.conditions.utc,
            accuracies: self.conditions.accuracies,
            responders: self.conditions.responders,
            crls: self.conditions.crls,
            responses: self.conditions.responses,
        }
    }

    /// Every CRL, each once, and every basic OCSP response, with the element
    /// carrying each: those of `KeyInfo` and of the unsigned properties, the
    /// tokens' and the caller's.
    fn status_sources<'d>(
        &self,
        key_info: &'d [(NodeIdentity, CertificateList<'d>)],
        carried: &'d Carried<'d>,
        external: &'d External<'d>,
    ) -> Result<
        (
            Distinct<&'d CertificateList<'d>>,
            OwnedVec<Placed<'d, &'d BasicResponse<'d>>>,
        ),
        Error,
    >
    where
        'c: 'd,
    {
        let memory = self.parser.memory();
        let (mut lists, mut responses) = (memory.vector(), memory.vector());
        let mut add_list = |value: &'d CertificateList<'d>, place| {
            lists.try_push(Placed {
                bytes: value.as_bytes(),
                value,
                place,
            })
        };
        let mut add_response = |value: &'d BasicResponse<'d>, place| {
            responses.try_push(Placed {
                bytes: value.as_bytes(),
                value,
                place,
            })
        };
        let embedded = key_info.iter().chain(&self.values.lists);
        for (node, list) in embedded.chain(&carried.lists) {
            add_list(list, Some(*node))?;
        }
        for (node, response) in self.values.responses.iter().chain(&carried.responses) {
            add_response(response, Some(*node))?;
        }
        for list in external.crls() {
            add_list(list, None)?;
        }
        for response in external.responses() {
            add_response(response, None)?;
        }
        Ok((distinct(&lists, memory)?, responses.into_owned()))
    }

    /// The process over the established facts.
    fn conclude<'d, R>(
        &self,
        Search { signer, truncated }: Search<'d>,
        mut stamps: Stamps,
        evidence: &Evidence<'d>,
        catalogue: &Catalogue<'_>,
        unread: Unread<'_>,
        visitor: impl for<'r> FnOnce(&SignatureDecision<'r>) -> R,
    ) -> Result<R, ValidationError> {
        let memory = evidence.memory;
        let conditions = self.conditions;
        let claimed_time = self.claimed_time()?;
        let mut found = SignatureDecision {
            decision: Decision::Finding(SubIndication::NoSigningCertificateFound),
            stage: None,
            current: None,
            best_signature_time: None,
            claimed_time,
            syntax: self.signed.map(Signed::syntax),
            signer: signer.map(|signer| signer.certificate),
            signer_status: None,
            countersigns: self.countersigns,
            chains: &[],
            tokens: &[],
            token_faults: &stamps.faults,
            unsupported_timestamps: self.unsupported,
            unread_timestamps: unread.timestamps,
            truncated: truncated || stamps.truncated,
            unread: unread.cause,
        };
        // A reference the policy refuses was never digested: the constraints
        // on the signature fail before any building block runs.
        let refused = self.policy_refuses_reference();
        let Some(Identified {
            certificate: signer,
            key,
        }) = signer.filter(|_| !refused)
        else {
            if refused {
                found.decision = Decision::Finding(SubIndication::SigConstraintsFailure);
            }
            found.tokens = &stamps.decisions;
            return Ok(visitor(&found));
        };
        let paths = path_facts(self.session, signer, evidence)
            .map_err(|error| ValidationError::Status(Box::new(error)))?;
        let views = paths.views(conditions.anchors, memory)?;
        let requirements = &self.rules.requirements;
        let materials = signature_materials(
            self.admitted_suite()?,
            self.result,
            key,
            self.rules.reference_hashes,
            memory,
        )?;
        let references = self.references(memory)?;
        let elements = self.elements(claimed_time.is_some(), stamps.content.is_some())?;
        let facts = Facts {
            format: Format::Conformant,
            context: Context::Ready,
            signer: Some(paths.signer()),
            references: &references,
            value: value_state(&self.result.status),
            materials: &materials.all,
            signed_attribute_materials: &[],
            elements,
            time: Time {
                after: None,
                before: None,
            },
            content_timestamp: stamps.content,
            paths: &views,
            truncated: paths.truncated,
            order: Order::Coherent,
            signature_timestamp: stamps.has_signature_timestamp(unread.timestamps),
            signature_timestamps: &stamps.signature,
            claimed_signing_time: claimed_time,
            utc: Some(conditions.utc),
            changes: Changes::NotApplicable,
            now: conditions.now,
        };
        let proven = provable(&materials, requirements, conditions.now);
        let own = past(Catalogue::VALUE, proven, signer, &paths, catalogue, memory)?;
        let report = LongTerm {
            requirements,
            anchors: conditions.anchors,
            model: self.session.certificate_path_validity().model,
            catalogue,
            memory,
        }
        .validate(&facts, &own, &mut stamps.tokens)?;
        for answer in report.timestamps() {
            let ordinal = stamps.tokens[answer.index].ordinal;
            stamps.decisions[ordinal].decision = Some(answer.decision);
        }
        if self.unconfirmed && report.decision == Decision::Passed {
            // EN 319 102-1 §5.2.3: the signed reference to the certificate is
            // what identifies the signer.
            found.signer = None;
            found.tokens = &stamps.decisions;
            return Ok(visitor(&found));
        }
        let chains = paths.decisions(memory)?;
        found.decision = report.decision;
        found.stage = Some(report.stage);
        found.current = Some(report.current);
        found.best_signature_time = Some(report.best_signature_time);
        found.signer_status = report.current.axes.revocation;
        found.chains = &chains;
        found.tokens = &stamps.decisions;
        found.truncated |= paths.truncated;
        Ok(visitor(&found))
    }

    /// The signing time the signed properties claim.
    fn claimed_time(&self) -> Result<Option<Instant>, ValidationError> {
        match self.signed {
            Some(own) => signer::claimed_time(self.document, own, self.access),
            None => Ok(None),
        }
    }

    /// The elements the signature carries, beside what was found of its
    /// claimed signing time and content timestamps.
    fn elements(&self, claimed: bool, content: bool) -> Result<Elements, ValidationError> {
        let mut elements = match self.signed {
            Some(signed) => signed.elements(self.access, self.enclosing)?,
            None => Elements::NONE,
        };
        if claimed {
            elements = elements.with(Element::ClaimedSigningTime);
        }
        if content {
            elements = elements.with(Element::ContentTimestamp);
        }
        Ok(elements)
    }

    fn policy_refuses_reference(&self) -> bool {
        signed_objects(self.result).any(|reference| {
            matches!(
                reference.status,
                DsigStatus::Invalid(FailureReason::ReferencePolicyViolation { .. })
            )
        })
    }

    /// The state of each signed data object. EN 319 132-1 V1.3.1 §5.2.7.2: a
    /// countersignature signs the embedding signature's value; one that does
    /// not fails that data item's hash.
    fn references(&self, memory: &Memory) -> Result<OwnedVec<Reference>, Error> {
        let mut references = memory.vector();
        for reference in signed_objects(self.result) {
            references.try_push(reference_state(&reference.status, &reference.uri))?;
        }
        if self.countersigns == Some(false) {
            references.try_push(Reference::Mismatch)?;
        }
        Ok(references.into_owned())
    }

    /// The suite of the verified signature, if the rules admit its method.
    fn admitted_suite(&self) -> Result<Option<Suite>, ValidationError> {
        if !is_authenticated(self.result) {
            return Ok(None);
        }
        let selected = self
            .session
            .select_signature(self.signature)
            .map_err(Error::from)?;
        let method = selected.signature_method().map_err(Error::from)?;
        Ok(suite_of(method.algorithm, method.has_context)
            .filter(|_| self.rules.admits_method(method.algorithm)))
    }
}
