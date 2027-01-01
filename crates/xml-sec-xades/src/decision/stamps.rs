//! The timestamp tokens of one signature as the validation processes read
//! them (EN 319 102-1 V1.4.1 §5.4).

use super::TrustedAnchor;
use super::catalogue::Catalogue;
use super::chains::{Evidence, PathFacts, path_facts};
use super::long_term::Token;
use super::material::{imprint_hash, token_finding, token_materials};
use super::reading::Timestamps;
use crate::basic::{TimestampCheckError, ValidationError};
use crate::fault::is_token_rejected;
use crate::level::{OwnCheck, Refusal};
use crate::tokens::{TimestampRole, TokenIntegrity};
use crate::{Document, Error};
use alloc::boxed::Box;
use core::convert::Infallible;
use structured_asn1::memory::{Memory, OwnedVec, Work};
use structured_ltv::material::CoverageError;
use structured_ltv::timestamp::{Interval, TemporalError};
use structured_ltv::validation::long_term::{Covered, Decision};
use structured_ltv::validation::{
    Changes, Context, Custom, Elements, Facts, Format, Hash, Material, Order, Outcome,
    Requirements, SignatureTimestamp, SubIndication, Time, Value,
};
use structured_pkix::Certificate;
use structured_pkix::temporal::Instant;
use structured_xades::xml::Access;
use xml_sec::document::NodeIdentity;
use xml_sec::xmldsig::cms::CmsProvider;

/// What is known about one timestamp token of the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenDecision {
    pub(super) role: TimestampRole,
    pub(super) property: NodeIdentity,
    pub(super) integrity: TokenIntegrity,
    pub(super) generated: Option<Interval>,
    pub(super) current: Option<Decision>,
    pub(super) decision: Option<Decision>,
}

impl TokenDecision {
    /// What its property stamps.
    #[must_use]
    pub fn role(&self) -> TimestampRole {
        self.role
    }

    /// Its timestamp property.
    #[must_use]
    pub fn property(&self) -> NodeIdentity {
        self.property
    }

    /// What its own checks established, before any path.
    #[must_use]
    pub fn integrity(&self) -> TokenIntegrity {
        self.integrity
    }

    /// When it was generated, for a token whose own checks held. A token whose
    /// accuracy neither it nor the caller states is rejected by its profile.
    #[must_use]
    pub fn generated(&self) -> Option<Interval> {
        self.generated
    }

    /// Its validation at the current time (§5.4). None for a token whose
    /// signer is not available or that was generated after that time, which
    /// proves nothing at it.
    #[must_use]
    pub fn current(&self) -> Option<Decision> {
        self.current
    }

    /// Its validation once later timestamps are taken into account (§5.6),
    /// where the long-term process reached it.
    #[must_use]
    pub fn decision(&self) -> Option<Decision> {
        self.decision
    }
}

/// Why the check of one token stopped at something the token, or what its
/// property stamps, is not allowed to be.
#[derive(Debug)]
pub struct TokenFault {
    pub(super) token: usize,
    pub(super) cause: Box<TimestampCheckError>,
}

impl TokenFault {
    /// The position of the token among [`SignatureDecision::tokens`](crate::SignatureDecision::tokens).
    #[must_use]
    pub fn token(&self) -> usize {
        self.token
    }

    /// The original cause.
    #[must_use]
    pub fn cause(&self) -> &TimestampCheckError {
        &self.cause
    }
}

/// Every token, its place in the long-term process and what it says about
/// the signature.
pub(super) struct Stamps {
    pub(super) decisions: OwnedVec<TokenDecision>,
    pub(super) faults: OwnedVec<TokenFault>,
    pub(super) tokens: OwnedVec<Token>,
    pub(super) signature: OwnedVec<SignatureTimestamp>,
    /// The latest generation time a valid content timestamp proves: the
    /// signature was made after it (§5.3.4 steps 4 and 6).
    pub(super) content: Option<Instant>,
    /// A bound of the policy stopped the path search of some authority.
    pub(super) truncated: bool,
}

impl Stamps {
    /// Whether the signature has a timestamp over its value, valid or not,
    /// among these or those of `unread`, whose tokens do not read.
    pub(super) fn has_signature_timestamp(&self, unread: &[TimestampRole]) -> bool {
        let mut roles = self.decisions.iter().map(|token| &token.role).chain(unread);
        roles.any(|role| *role == TimestampRole::Signature)
    }
}

impl Stamps {
    /// The stamps of a signature none of whose tokens could be read.
    pub(super) fn none(memory: &Memory) -> Self {
        Self {
            decisions: memory.vector().into_owned(),
            faults: memory.vector().into_owned(),
            tokens: memory.vector().into_owned(),
            signature: memory.vector().into_owned(),
            content: None,
            truncated: false,
        }
    }
}

/// What checking the tokens of one signature reads.
pub(super) struct TokenScope<'c, 'd, 'a, 'v, 's, 'i, W: Work> {
    pub(super) access: &'c Access<'c, Document<'a, 'v, 's, 'i, W>, W>,
    pub(super) timestamps: &'c Timestamps<'c, 'a, 'v, 's, 'i, W>,
    pub(super) check: OwnCheck<'d, 'd, 'a, 'v, 's, 'i, W>,
    pub(super) cms: &'c CmsProvider<'c>,
    pub(super) evidence: &'c Evidence<'d>,
    pub(super) requirements: &'c Requirements<'c>,
    pub(super) anchors: &'c [TrustedAnchor<'c>],
    pub(super) catalogue: &'c Catalogue<'c>,
}

/// A token whose own checks held and whose generation is placed in time.
struct Sound<'d> {
    signer: &'d Certificate<'d>,
    generated: Interval,
}

/// The result of one token's own checks.
enum Checked<'d> {
    Sound(Sound<'d>),
    /// Its checks held, and the caller's UTC facts do not cover its time.
    Unplaced,
    Failed(TokenIntegrity),
    /// The check stopped at a fault of the token.
    Faulty(Box<TimestampCheckError>),
}

impl<'d, W: Work> TokenScope<'_, 'd, '_, '_, '_, '_, W> {
    /// Check every token and assess the authority of each sound one.
    pub(super) fn assess(&self) -> Result<Stamps, ValidationError> {
        let memory = self.evidence.memory;
        let sources = self.check.tokens.sources();
        let (mut decisions, mut tokens) = (memory.vector(), memory.vector());
        let (mut signature, mut faults) = (memory.vector(), memory.vector());
        let (mut content, mut truncated) = (None, false);
        for (ordinal, source) in sources.iter().enumerate() {
            let checked = self.own_checks(ordinal)?;
            let integrity = match &checked {
                Checked::Failed(integrity) => *integrity,
                Checked::Faulty(_) => TokenIntegrity::Rejected,
                Checked::Sound(_) | Checked::Unplaced => TokenIntegrity::Intact,
            };
            let mut decision = TokenDecision {
                role: source.role(),
                property: source.property(),
                integrity,
                generated: None,
                current: None,
                decision: None,
            };
            let mut past = None;
            match checked {
                Checked::Failed(_) => {
                    decision.current = token_finding(integrity).map(Decision::Finding);
                }
                Checked::Faulty(cause) => {
                    decision.current = token_finding(integrity).map(Decision::Finding);
                    let token = ordinal;
                    faults
                        .try_push(TokenFault { token, cause })
                        .map_err(Error::from)?;
                }
                Checked::Unplaced => {
                    let finding = SubIndication::Custom(Custom::TimeUncertain);
                    decision.current = Some(Decision::Finding(finding));
                }
                Checked::Sound(sound) => {
                    decision.generated = Some(sound.generated);
                    // One generated later did not exist at the validation
                    // time, so it proves nothing then.
                    if sound.generated.latest <= self.evidence.now {
                        let session = self.check.document.session();
                        let paths = path_facts(session, sound.signer, self.evidence)
                            .map_err(|error| ValidationError::Status(Box::new(error)))?;
                        truncated |= paths.truncated;
                        let signer = self.check.tokens.readings()[ordinal].token().signer();
                        let admitted = self.evidence.admitted_methods;
                        let materials = token_materials(signer, sound.signer, admitted, memory)?;
                        let (outcome, deciding) = self.authority(&materials, &paths)?;
                        decision.current = Some(Decision::from(outcome));
                        past = Some(super::long_term::past(
                            Catalogue::token(ordinal),
                            &materials,
                            sound.signer,
                            &paths,
                            deciding,
                            self.catalogue,
                            memory,
                        )?);
                    }
                }
            }
            if source.role() == TimestampRole::Signature
                && let Some(result) = signature_timestamp(&decision)
            {
                signature.try_push(result).map_err(Error::from)?;
            }
            if is_content(source.role()) && decision.current == Some(Decision::Passed) {
                content = content.max(decision.generated.map(|generated| generated.earliest));
            }
            if let (Some(current), Some(generated)) = (decision.current, decision.generated) {
                tokens
                    .try_push(Token {
                        ordinal,
                        generated: generated.latest,
                        not_before: Some(generated.earliest),
                        imprint: self.imprint(ordinal)?,
                        current,
                        covered: self.covered(ordinal)?,
                        past,
                    })
                    .map_err(Error::from)?;
            }
            decisions.try_push(decision).map_err(Error::from)?;
        }
        Ok(Stamps {
            decisions: decisions.into_owned(),
            faults: faults.into_owned(),
            tokens: tokens.into_owned(),
            signature: signature.into_owned(),
            content,
            truncated,
        })
    }

    fn own_checks(&self, ordinal: usize) -> Result<Checked<'d>, ValidationError> {
        let actor = match self.check.checked(self.cms, ordinal) {
            Ok(Ok(actor)) => actor,
            // One malformed token says nothing of the others.
            Err(ValidationError::Timestamp(error)) if is_token_rejected(&error) => {
                return Ok(Checked::Faulty(error));
            }
            Err(error) => return Err(error),
            Ok(Err(refusal)) => {
                return Ok(Checked::Failed(match refusal {
                    Refusal::MissingSigner => TokenIntegrity::MissingSigner,
                    Refusal::Imprint => TokenIntegrity::ImprintMismatch,
                    Refusal::Signature => TokenIntegrity::SignatureInvalid,
                    Refusal::Content => TokenIntegrity::ContentMismatch,
                    Refusal::Profile => TokenIntegrity::Rejected,
                }));
            }
        };
        match actor
            .verified()
            .interval(self.evidence.utc, self.evidence.memory)
        {
            Ok(generated) => Ok(Checked::Sound(Sound {
                signer: actor.certificate(),
                generated,
            })),
            Err(TemporalError::Uncertain(_)) => Ok(Checked::Unplaced),
            Err(error @ TemporalError::Resource(_)) => Err(ValidationError::Time(error)),
        }
    }

    /// The basic validation of a sound token (§5.4 over §5.3.4): the X.509
    /// building block and the constraints on what its signature rests on
    /// decide it. Beside the outcome, the position of the chain it is of.
    fn authority(
        &self,
        materials: &[Material],
        paths: &PathFacts<'_>,
    ) -> Result<(Outcome, Option<usize>), ValidationError> {
        let memory = self.evidence.memory;
        let views = paths.views(self.anchors, memory)?;
        let deciding = paths
            .deciding(&views, self.requirements.crypto, self.evidence.now, memory)
            .map_err(Error::from)?;
        let facts = Facts {
            format: Format::Conformant,
            context: Context::Ready,
            signer: Some(deciding.signer),
            references: &[],
            value: Value::Verified,
            materials,
            signed_attribute_materials: &[],
            elements: Elements::NONE,
            time: Time {
                after: None,
                before: None,
            },
            content_timestamp: None,
            paths: deciding.paths,
            truncated: paths.truncated,
            order: Order::Coherent,
            signature_timestamp: false,
            signature_timestamps: &[],
            claimed_signing_time: None,
            utc: Some(self.evidence.utc),
            changes: Changes::NotApplicable,
            now: self.evidence.now,
        };
        // The element constraints are on the signature, not on its tokens.
        let requirements = Requirements {
            elements: Elements::NONE,
            ..*self.requirements
        };
        let outcome = structured_ltv::validation::validate(&facts, &requirements, memory)
            .map_err(Error::from)?;
        Ok((outcome, deciding.position))
    }

    fn imprint(&self, ordinal: usize) -> Result<Hash, ValidationError> {
        let reading = &self.check.tokens.readings()[ordinal];
        reading
            .token()
            .with_info(reading.reader(), |info, _, _| {
                Ok::<_, Infallible>(imprint_hash(info))
            })
            .map_err(|cause| ValidationError::TokenInfo(Box::new(cause)))
    }

    /// The objects token `ordinal` proves to have existed. A signature
    /// timestamp covers the signature value. One over the signature and its
    /// references, and an archive timestamp, cover besides it every object
    /// whose element their input takes in (EN 319 132-1 V1.3.1 §5.5.2,
    /// annex A.1.5.1). A content timestamp and one over the references alone
    /// cover no object of the catalogue.
    fn covered(&self, ordinal: usize) -> Result<OwnedVec<Covered>, ValidationError> {
        let memory = self.evidence.memory;
        let source = &self.check.tokens.sources()[ordinal];
        let mut covered = memory.vector();
        if is_content(source.role()) || source.role() == TimestampRole::ReferencesOnly {
            return Ok(covered.into_owned());
        }
        covered
            .try_push(Covered::Direct(Catalogue::VALUE))
            .map_err(Error::from)?;
        if source.role() == TimestampRole::Signature {
            return Ok(covered.into_owned());
        }
        let document = self.check.document;
        let index = source.stamp_index();
        let Some(coverage) = self.timestamps.coverage(document, index, memory)? else {
            return Ok(covered.into_owned());
        };
        let tokens = self
            .check
            .tokens
            .sources()
            .iter()
            .enumerate()
            .map(|(other, token)| (Catalogue::token(other), token.location().node));
        for (object, node) in tokens.chain(self.catalogue.places()) {
            if coverage
                .selects(node, self.access)
                .map_err(|error| coverage_error(&error))?
            {
                covered
                    .try_push(Covered::Direct(object))
                    .map_err(Error::from)?;
            }
        }
        Ok(covered.into_owned())
    }
}

fn is_content(role: TimestampRole) -> bool {
    matches!(
        role,
        TimestampRole::AllDataObjects | TimestampRole::IndividualDataObjects
    )
}

fn coverage_error(error: &CoverageError<NodeIdentity>) -> ValidationError {
    use structured_ltv::source::ScopeError;
    match error {
        CoverageError::Resource { cause, .. }
        | CoverageError::Scope(ScopeError::Resource { cause, .. }) => Error::from(*cause).into(),
        CoverageError::Scope(_) | CoverageError::Foreign { .. } => Error::Changed.into(),
    }
}

/// A signature timestamp's result as §5.5.4 step 3 reads it: one whose
/// imprint does not bind is discarded, one that binds and fails is a finding.
fn signature_timestamp(token: &TokenDecision) -> Option<SignatureTimestamp> {
    if token.integrity == TokenIntegrity::ImprintMismatch {
        return Some(SignatureTimestamp::ImprintMismatch);
    }
    Some(match token.current? {
        Decision::Passed => SignatureTimestamp::Passed(token.generated?.latest),
        Decision::Finding(sub) => SignatureTimestamp::Finding {
            sub,
            required: false,
        },
    })
}
