//! The ETSI EN 319 102-1 V1.4.1 decision on one signature.
//!
//! This module projects what one verified session established about a
//! signature into the facts of `structured_ltv::validation`, whose basic
//! (§5.3), with-time (§5.5) and long-term (§5.6) processes decide. No
//! signature, digest or path is judged by a second algorithm here.

mod catalogue;
mod chains;
mod fault;
mod long_term;
mod material;
mod signer;
mod stamps;

use alloc::boxed::Box;
use core::convert::Infallible;

use crate::basic::{ValidationError, enclosing_counter};
use crate::level::{
    ConfiguredResponder, External, Inputs, OwnCheck, incorporated_certificates, read_certificates,
};
use crate::tokens::END_OF_TIME;
use crate::{AuthorityAccuracy, Document, Error, Requirements as Level, accuracy, path};
use catalogue::{Catalogue, Distinct, Placed, distinct};
use chains::{Evidence, PathFacts, path_facts};
use fault::{is_unbound_counter, is_unreadable};
use long_term::{LongTerm, past};
use material::{reference_state, signature_materials, value_state};
use signer::Candidates;
use stamps::{Stamps, TokenScope};
use structured_asn1::memory::{Memory, OwnedVec, Work};
use structured_asn1::{Parser, Reader};
use structured_ltv::pki::status::Status;
use structured_ltv::validation::long_term::{Decision, Stage};
use structured_ltv::validation::{
    Anchor as Recognized, Chain, Changes, Context, Elements, Facts, Format, Hash, Order, Outcome,
    Path, Reference, Requirements, SubIndication, Time,
};
use structured_pkix::Certificate;
use structured_pkix::crl::CertificateList;
use structured_pkix::ocsp::BasicResponse;
use structured_pkix::path::Anchor;
use structured_pkix::temporal::{Instant, LeapTable};
use structured_xades::container::ContainerError;
use structured_xades::counter::Binding;
use structured_xades::material::{self as xades_material, Value, View};
use structured_xades::prepare::{self, Prepared};
use structured_xades::timestamp::{self, CarriedMaterial, TokenProfile, TokenView};
use structured_xades::xml::{Access, Xml as _};
use xml_sec::document::{DocumentIdentity, NodeIdentity};
use xml_sec::policy::TimestampTokenEncoding;
use xml_sec::xmldsig::{DsigError, DsigStatus, FailureReason, VerifiedSession, VerifyResult};

pub use chains::ChainRejection;
pub use material::{hash_of, suite_of};
pub use stamps::TokenDecision;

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

/// Everything a decision takes from outside the document. The compiled policy
/// of the session governs which algorithms, keys and paths are admitted at
/// all; these are the validation constraints of the process itself.
#[derive(Clone, Copy)]
pub struct Conditions<'a> {
    /// The cryptographic constraints with their expiry dates, the elements a
    /// signature must carry beyond its format's own and the maximum delay of
    /// a signature timestamp, where one applies.
    pub requirements: Requirements<'a>,
    /// The hashes admitted for a signed reference. `requirements` has one hash
    /// list for every material, so a hash admitted there for a signature
    /// suite is refused in a reference unless it is also listed here.
    pub reference_hashes: &'a [Hash],
    /// The maximum age of a revocation status at the time it is used for. None
    /// takes each source's own `nextUpdate`, and a source without one is not
    /// fresh (§5.2.5.4).
    pub max_freshness_seconds: Option<u64>,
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
}

/// The decision on one signature with the facts it rests on.
#[derive(Clone, Copy)]
pub struct SignatureDecision<'a> {
    decision: Decision,
    stage: Option<Stage>,
    current: Option<Outcome>,
    best_signature_time: Option<Instant>,
    claimed_time: Option<Instant>,
    signer: Option<&'a Certificate<'a>>,
    signer_status: Option<Status>,
    countersigns: Option<bool>,
    chains: &'a [ChainDecision<'a>],
    tokens: &'a [TokenDecision],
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

    /// The signing certificate, DER.
    #[must_use]
    pub fn signer(&self) -> Option<&'a [u8]> {
        self.signer.map(Certificate::as_bytes)
    }

    /// The signing certificate's own revocation status.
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

    /// Whether a bound of the policy stopped a path search. A conclusion other
    /// than a passed one is then not final: another chain may exist.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Why the qualifying properties, or their timestamp tokens and
    /// validation data, could not be read. The decision then rests on the
    /// rest of the signature alone.
    #[must_use]
    pub fn unread(&self) -> Option<&'a ValidationError> {
        self.unread
    }
}

impl PathFacts<'_> {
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
                anchor: anchors[chain.anchor].recognition,
                authorities: &chain.statuses,
                materials: &chain.materials,
                revocation_issuers: &chain.issuers,
                revocation_retry: chain.retry.map(|(retry, _)| retry),
            })?;
        }
        Ok(views.into_owned())
    }

    /// These chains as the caller reads them.
    fn decisions(&self, memory: &Memory) -> Result<OwnedVec<ChainDecision<'_>>, Error> {
        let mut decisions = memory.vector();
        for chain in &self.chains {
            decisions.try_push(ChainDecision {
                anchor: chain.anchor,
                chain: chain.chain,
                rejection: chain.rejection,
                authorities: &chain.statuses,
            })?;
        }
        Ok(decisions.into_owned())
    }
}

/// Decide `signature` by the validation processes of ETSI EN 319 102-1
/// V1.4.1 under `conditions`.
///
/// The session must have checked the signature's value and references; its
/// key need not have been established by a path, since every path of the
/// signer and of each timestamp authority is judged here, at
/// [`Conditions::now`]. A failed value or reference is part of the decision,
/// not an error. A signature without `XAdES` properties, or in a syntax this
/// operation does not read, is decided on its `KeyInfo` certificates and
/// `conditions` alone.
///
/// Nothing is fetched: only the document and `conditions` are read.
///
/// # Errors
/// Returns the original cause of a check that could not complete: an
/// exhausted budget, a failing provider, or a signature whose `XMLDSig`
/// processing was refused before its value was checked.
pub fn decide<W: Work, R>(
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
    let (prepared, mut unread) = match properties(session, &access, signature, enclosing.as_ref()) {
        Ok(prepared) => (prepared, None),
        Err(error) if is_unreadable(&error) => (None, Some(error)),
        Err(error) => return Err(error),
    };
    let parser = session.certificate_parser();
    let reader = parser.read(&[], 0).map_err(ValidationError::Operation)?;
    let stated = accuracy::read(&parser, conditions.accuracies)?;
    let scope = Scope {
        session,
        document: &document,
        access: &access,
        signature,
        result,
        prepared: prepared.as_ref(),
        countersigns,
        parser: &parser,
        reader: &reader,
        stated: &stated,
        conditions,
    };
    let mut visitor = Some(visitor);
    if let Some(prepared) = scope.prepared.filter(|_| scope.authenticated()) {
        let profile = match session.timestamp_token_encoding() {
            TimestampTokenEncoding::Declared => TokenProfile::Etsi,
            TimestampTokenEncoding::Ber => TokenProfile::Cms,
        };
        let read = timestamp::with_tokens(
            &document,
            prepared,
            &reader,
            profile,
            |operation, tokens| {
                Ok::<_, Infallible>(
                    xades_material::with_values(
                        &document,
                        prepared,
                        operation,
                        |operation, view| {
                            let pools = Pools {
                                operation,
                                tokens: &tokens,
                                view: &view,
                            };
                            let visitor = visitor.take();
                            Ok::<_, Infallible>(
                                visitor.map(|visitor| scope.decide(Some(&pools), None, visitor)),
                            )
                        },
                    )
                    .map_err(|error| ValidationError::Material(Box::new(error))),
                )
            },
        );
        let error = match read {
            Ok(Ok(Some(decided))) => return decided,
            Ok(Ok(None)) => Error::Changed.into(),
            Ok(Err(error)) => error,
            Err(error) => ValidationError::Tokens(Box::new(error)),
        };
        if !is_unreadable(&error) {
            return Err(error);
        }
        unread = Some(error);
    }
    match visitor {
        Some(visitor) => scope.decide(None, unread.as_ref(), visitor),
        // A fault raised after the decision was handed out.
        None => Err(unread.unwrap_or_else(|| Error::Changed.into())),
    }
}

/// The verification result of `signature`, when its value was checked.
fn checked_result<'e, W: Work>(
    session: &'e VerifiedSession<'_, '_, '_, W>,
    signature: NodeIdentity,
) -> Result<&'e VerifyResult, Error> {
    session
        .evidence()
        .signatures()
        .iter()
        .find(|entry| entry.identity() == signature)
        .ok_or(Error::UnknownSignature)?
        .result()
        .as_ref()
        .map_err(|_| {
            Error::Verification(DsigError::InvalidRequest {
                reason: "the Signature was refused before its value was checked",
            })
        })
}

type PreparedIn<'a, 'v, 's, 'i, W> = Prepared<Document<'a, 'v, 's, 'i, W>>;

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

/// The qualifying properties of `signature`: none for a signature without
/// them or in another syntax.
fn properties<'a, 'v, 's, 'i, W: Work>(
    session: &VerifiedSession<'v, 's, 'i, W>,
    access: &Access<'_, Document<'a, 'v, 's, 'i, W>, W>,
    signature: NodeIdentity,
    enclosing: Option<&BindingIn<'a, 'v, 's, 'i, W>>,
) -> Result<Option<PreparedIn<'a, 'v, 's, 'i, W>>, ValidationError> {
    if crate::ts101903::ts101903_signature(session, access, signature)? {
        return Ok(None);
    }
    // The base structure alone: which level the signature reaches is another
    // question, and every timestamp and value it carries is read either way.
    match prepare::prepare(access, signature, Level::Basic, enclosing) {
        Ok(prepared) => Ok(Some(prepared)),
        Err(prepare::Error::Container(ContainerError::Missing {
            local: "QualifyingProperties",
            ..
        })) => Ok(None),
        Err(error) => Err(ValidationError::Prepare(Box::new(error))),
    }
}

/// The timestamp tokens and validation data of the document, frozen.
struct Pools<'p, 't> {
    operation: &'p Reader<'t>,
    tokens: &'p TokenView<'t, NodeIdentity, DocumentIdentity, u64>,
    view: &'p View<'t, NodeIdentity, DocumentIdentity, u64>,
}

/// One signature and everything the decision reads about it.
struct Scope<'c, 'a, 'v, 's, 'i, W: Work> {
    session: &'c VerifiedSession<'v, 's, 'i, W>,
    document: &'c Document<'a, 'v, 's, 'i, W>,
    access: &'c Access<'c, Document<'a, 'v, 's, 'i, W>, W>,
    signature: NodeIdentity,
    result: &'c VerifyResult,
    prepared: Option<&'c PreparedIn<'a, 'v, 's, 'i, W>>,
    countersigns: Option<bool>,
    parser: &'c Parser,
    reader: &'c Reader<'c>,
    stated: &'c [accuracy::Stated<'c>],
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
    /// Whether some key verified the signature value.
    fn authenticated(&self) -> bool {
        !matches!(
            self.result.status,
            DsigStatus::Invalid(FailureReason::SignatureMismatch | FailureReason::KeyNotFound)
        )
    }

    /// Every certificate the signature, its tokens and its validation data
    /// carry or the caller supplies, with the element carrying each.
    fn certificates<'d>(
        &self,
        pools: Option<&'d Pools<'d, 'd>>,
        key_info: &'d [(NodeIdentity, Certificate<'d>)],
        supplied: [&'d [Certificate<'d>]; 2],
        basic: &'d [Placed<'d, &'d BasicResponse<'d>>],
    ) -> Result<Certificates<'d>, Error> {
        let memory = self.parser.memory();
        let mut placed = memory.vector();
        let mut add = |value: &'d Certificate<'d>, place| {
            placed.try_push(Placed {
                bytes: value.as_bytes(),
                value,
                place,
            })
        };
        for (node, certificate) in key_info {
            add(certificate, Some(*node))?;
        }
        if let Some(pools) = pools {
            for value in pools.view.values() {
                if let Value::Certificate(certificate) = &value.value {
                    add(certificate, Some(value.location.node))?;
                }
            }
            for (source, reading) in pools.tokens.sources().iter().zip(pools.tokens.readings()) {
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

    /// Decide over `pools`, or over the signature alone without them.
    fn decide<R>(
        &self,
        pools: Option<&Pools<'_, '_>>,
        unread: Option<&ValidationError>,
        visitor: impl for<'d> FnOnce(&SignatureDecision<'d>) -> R,
    ) -> Result<R, ValidationError> {
        let memory = self.parser.memory();
        let conditions = self.conditions;
        let decoded = path::key_info_certificates(self.session, [self.signature], memory)?;
        let mut key_info = memory.vector();
        for (node, bytes) in &decoded {
            // A KeyInfo value that is no certificate identifies nobody.
            let read = Certificate::read(self.parser, bytes, 0);
            if let Some(certificate) = material::readable(read)? {
                key_info
                    .try_push((*node, certificate))
                    .map_err(Error::from)?;
            }
        }
        let supplied = self.supplied()?;
        let (anchors, configured) = (supplied.anchors(), &supplied.configured);
        let supplied_parent = self
            .parser
            .read(&[], 0)
            .map_err(ValidationError::Operation)?;
        let external = External::read(self.parser, &self.inputs(), &supplied_parent)?;
        let carried = match pools {
            Some(pools) => match pools.tokens.material_in(pools.operation) {
                Ok(carried) => Some(carried),
                Err(error) => return Err(ValidationError::Carried(Box::new(error))),
            },
            None => None,
        };
        let (lists, basic) = self.status_sources(pools, carried.as_ref(), &external)?;
        let certificates =
            self.certificates(pools, &key_info, [&supplied.named, configured], &basic)?;
        let responses = distinct(&basic, memory)?;
        let mut offered = memory.vector();
        for anchor in anchors {
            offered
                .try_push(Anchor::from_certificate(anchor))
                .map_err(Error::from)?;
        }
        let mut pool = memory.vector();
        for certificate in certificates.values.iter().copied() {
            let anchor = anchors
                .iter()
                .any(|anchor| anchor.as_bytes() == certificate.as_bytes());
            if !anchor {
                pool.try_push(certificate).map_err(Error::from)?;
            }
        }
        let evidence = Evidence {
            pool: &pool,
            anchors,
            offered: &offered,
            lists: &lists.values,
            responses: &responses.values,
            responders: conditions.responders,
            configured,
            utc: conditions.utc,
            max_freshness_seconds: conditions.max_freshness_seconds,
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
            self.prepared,
            &Candidates {
                known: &certificates.values,
                key_info: &own,
            },
            self.authenticated(),
            memory,
        )?;
        let stamps = match (self.prepared, pools) {
            (Some(prepared), Some(pools)) => {
                let named = (&*supplied.named, &supplied_parent);
                self.stamps(prepared, pools, named, &evidence, &catalogue)?
            }
            _ => Stamps::none(memory),
        };
        self.conclude(signer, stamps, &evidence, &catalogue, unread, visitor)
    }

    /// Check every timestamp token of the signature's own properties.
    fn stamps<'d>(
        &self,
        prepared: &PreparedIn<'a, 'v, 's, 'i, W>,
        pools: &'d Pools<'d, 'd>,
        (named, named_parent): (&'d [Certificate<'d>], &'d Reader<'d>),
        evidence: &Evidence<'d>,
        catalogue: &Catalogue<'_>,
    ) -> Result<Stamps, ValidationError> {
        let document_der = incorporated_certificates(pools.view, evidence.memory)?;
        let incorporated = read_certificates(self.parser, &document_der)?;
        TokenScope {
            access: self.access,
            prepared,
            check: OwnCheck {
                document: self.document,
                prepared,
                stamps: None,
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
            conditions: self.conditions,
            model: self.session.certificate_path_validity().model,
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
    /// carrying each: the document's, its tokens' and the caller's.
    fn status_sources<'d>(
        &self,
        pools: Option<&'d Pools<'d, 'd>>,
        carried: Option<&'d CarriedMaterial<'d, NodeIdentity, DocumentIdentity, u64>>,
        external: &'d External<'d>,
    ) -> Result<
        (
            Distinct<&'d CertificateList<'d>>,
            OwnedVec<Placed<'d, &'d BasicResponse<'d>>>,
        ),
        Error,
    > {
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
        if let Some(pools) = pools {
            for value in pools.view.values() {
                if let Value::Crl(list) = &value.value {
                    add_list(list, Some(value.location.node))?;
                }
            }
            for basic in pools.view.basic_responses() {
                add_response(basic.response(), Some(basic.location().node))?;
            }
            let token = |index: usize| Some(pools.tokens.sources().get(index)?.location().node);
            if let Some(carried) = carried {
                for list in carried.crls() {
                    add_list(&list.value, token(list.origin.token))?;
                }
                for basic in carried.basic_responses() {
                    add_response(&basic.value, token(basic.origin.token))?;
                }
            }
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
        signer: Option<&'d Certificate<'d>>,
        mut stamps: Stamps,
        evidence: &Evidence<'d>,
        catalogue: &Catalogue<'_>,
        unread: Option<&ValidationError>,
        visitor: impl for<'r> FnOnce(&SignatureDecision<'r>) -> R,
    ) -> Result<R, ValidationError> {
        let memory = evidence.memory;
        let conditions = self.conditions;
        let claimed_time = match self.prepared.filter(|_| self.authenticated()) {
            Some(prepared) => signer::claimed_time(self.document, prepared, self.access)?,
            None => None,
        };
        let mut found = SignatureDecision {
            decision: Decision::Finding(SubIndication::NoSigningCertificateFound),
            stage: None,
            current: None,
            best_signature_time: None,
            claimed_time,
            signer,
            signer_status: None,
            countersigns: self.countersigns,
            chains: &[],
            tokens: &[],
            truncated: stamps.truncated,
            unread,
        };
        // A reference the policy refuses was never digested: the constraints
        // on the signature fail before any building block runs.
        let refused = self.policy_refuses_reference();
        let Some(signer) = signer.filter(|_| !refused) else {
            if refused {
                found.decision = Decision::Finding(SubIndication::SigConstraintsFailure);
            }
            found.tokens = &stamps.decisions;
            return Ok(visitor(&found));
        };
        let paths = path_facts(self.session, signer, evidence)
            .map_err(|error| ValidationError::Status(Box::new(error)))?;
        let views = paths.views(conditions.anchors, memory)?;
        let method = self.signature_method()?;
        let materials = signature_materials(
            method,
            self.result,
            signer,
            conditions.reference_hashes,
            memory,
        )?;
        let references = self.references(memory)?;
        let elements = self.prepared.map_or(Elements::NONE, |prepared| {
            signer::elements::<W>(prepared, claimed_time.is_some(), stamps.content.is_some())
        });
        let facts = Facts {
            format: Format::Conformant,
            context: Context::Ready,
            signer: Some(paths.signer),
            references: &references,
            value: value_state(&self.result.status),
            materials: &materials,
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
            signature_timestamp: stamps
                .decisions
                .iter()
                .any(|token| token.role == crate::TimestampRole::Signature),
            signature_timestamps: &stamps.signature,
            claimed_signing_time: claimed_time,
            utc: Some(conditions.utc),
            changes: Changes::NotApplicable,
            now: conditions.now,
        };
        let model = self.session.certificate_path_validity().model;
        let own = past(Catalogue::VALUE, signer, &paths, model, catalogue, memory)?;
        let report = LongTerm {
            requirements: &conditions.requirements,
            anchors: conditions.anchors,
            model,
            catalogue,
            memory,
        }
        .validate(&facts, &own, &mut stamps.tokens)?;
        for answer in report.timestamps() {
            let ordinal = stamps.tokens[answer.index].ordinal;
            stamps.decisions[ordinal].decision = Some(answer.decision);
        }
        let chains = paths.decisions(memory)?;
        found.decision = report.decision;
        found.stage = Some(report.stage);
        found.current = Some(report.current);
        found.best_signature_time = Some(report.best_signature_time);
        found.signer_status = Some(paths.signer.revocation);
        found.chains = &chains;
        found.tokens = &stamps.decisions;
        found.truncated |= paths.truncated;
        Ok(visitor(&found))
    }

    fn policy_refuses_reference(&self) -> bool {
        self.result.signed_info_references.iter().any(|reference| {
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
        for reference in &self.result.signed_info_references {
            references.try_push(reference_state(&reference.status, &reference.uri))?;
        }
        if self.countersigns == Some(false) {
            references.try_push(Reference::Mismatch)?;
        }
        Ok(references.into_owned())
    }

    fn signature_method(
        &self,
    ) -> Result<Option<xml_sec::xmldsig::SignatureAlgorithm>, ValidationError> {
        if !self.authenticated() {
            return Ok(None);
        }
        let selected = self
            .session
            .select_signature(self.signature)
            .map_err(Error::from)?;
        let method = selected.signature_method().map_err(Error::from)?;
        Ok(Some(method.algorithm))
    }
}
