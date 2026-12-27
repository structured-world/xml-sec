//! One reading of the document, or a second one if the policy permits it.

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use core::cell::RefCell;

use crate::c14n::serialize::streamed::StreamedCanonicalizer;
use crate::c14n::sink::ByteSink;
use crate::c14n::{C14nAlgorithm, C14nError};
use crate::document::{DocumentParseSettings, StreamingWork, XmlDocument, XmlDocumentError};
use crate::operation::OperationExecutionContext;
use crate::policy::{ManifestProcessing, PolicyViolation, StreamingSourceReplay};
use crate::provider::ProviderCapability;
use crate::xml::dom::{Node, NodeId, ParseError, ParseLimits};
use crate::xml::stream::{EventReader, Failure, Units};
use crate::xmldsig::DigestOutput;
use crate::xmldsig::parse::Reference;
use crate::xmldsig::streamed::characters::{StreamedText, too_long_markup};
use crate::xmldsig::streamed::prologue::{Prologue, Wanted};
use crate::xmldsig::streamed::walk::{
    Content, Form, Occurrence, Passing, Positions, Stop, Target, Walk,
};
use crate::xmldsig::streamed::{
    NotStreamable, StreamedElement, StreamedInput, StreamedPathStep, StreamedReference,
    StreamedVerification,
};
use crate::xmldsig::transforms::{
    DEFAULT_IMPLICIT_C14N_URI, DigestRequest, OctetDigest, ReferenceDigest, ReferenceDigestError,
    RetainedCharge, Transform, TransformExecutionBudget,
};
use crate::xmldsig::types::TransformError;
use crate::xmldsig::uri::{UriReferenceResolver, dereferences_in_document, is_xpointer_root};

use super::super::{
    DsigError, ReferenceCoverage, ReferenceProcessingError, ReferenceSet, SignatureSelection,
    VerificationCapture, VerificationOperationBudgets, VerifyContext, element_coverage,
    map_document_parse_error, verification_resolver, verify_signature_node,
};

pub(super) fn verify<'s>(
    ctx: &'s VerifyContext<'_>,
    input: StreamedInput<'s>,
) -> Result<StreamedVerification, DsigError> {
    if !ctx.provider.supports(ProviderCapability::ConcurrentDigests) {
        return Err(NotStreamable::Provider(ctx.provider.name()).into());
    }
    let work = StreamingWork::new(ctx.policy.resources.max_streaming_work_bytes);
    let transforms = ctx.transform_budget().within_streaming(&work);
    #[cfg(feature = "xslt")]
    ctx.resume_stylesheets(&transforms)?;
    let operation = Operation {
        ctx,
        settings: DocumentParseSettings::from_policy(ctx.policy.xml, &ctx.policy.resources)
            .with_backend(ctx.xml_backend),
        work,
    };
    let mut prologue = operation.prologue(input)?;
    let document = operation.held_document(&mut prologue, &transforms)?;
    let budgets = ctx.operation_budgets(transforms);
    let mut plan = OperationExecutionContext::new(
        &*ctx.policy,
        &budgets,
        Some((document.identity(), document.generation())),
    );
    document.with_view(|view| {
        let signature = held_signature(view.document().root_element(), prologue.open.len());
        let resolver = verification_resolver(view, ctx).holding_only(signature.id());
        let evidence = prologue.element.clone();
        let reading = Reading {
            operation: &operation,
            signature: signature.id(),
            unread: RefCell::new(Some(prologue)),
            read: RefCell::new(None),
        };
        let mut result = verify_signature_node(
            view, ctx, ctx.key, &mut plan, &resolver, signature, &reading,
        )?;
        // Whatever the outcome, it holds for a document that was read whole.
        let mut read = reading.finish(&resolver, &budgets)?;
        read.references
            .resize_with(result.signed_info_references.len(), Read::default);
        let references = result
            .signed_info_references
            .iter_mut()
            .zip(read.references)
            .map(|(result, read)| {
                // The nodes of the small document are none of the caller's.
                result.reference_identity = None;
                result.target_identity = None;
                if let Some(coverage) = read.coverage {
                    result.coverage = coverage;
                }
                read.evidence
            })
            .collect();
        Ok(StreamedVerification {
            result,
            signature: evidence,
            references,
            document_digest: read.document,
            reread: read.reread,
        })
    })
}

/// The signature inside the `around` elements of the small document.
fn held_signature<'v>(root: Node<'v, 'v>, around: usize) -> Node<'v, 'v> {
    (0..around).fold(root, |element, _| {
        element
            .first_element_child()
            .expect("the signature is the only content of the elements around it")
    })
}

/// What stays the same for all readings of one operation.
struct Operation<'s, 'a> {
    ctx: &'s VerifyContext<'a>,
    settings: DocumentParseSettings,
    work: StreamingWork,
}

impl<'s> Operation<'s, '_> {
    fn begin(&self, input: StreamedInput<'s>, hold: bool) -> Result<StreamedText<'s>, DsigError> {
        StreamedText::begin(
            input,
            self.ctx.provider,
            &self.ctx.policy.resources,
            self.work.clone(),
            hold,
        )
    }

    fn events(&self, text: StreamedText<'s>) -> Result<EventReader<StreamedText<'s>>, DsigError> {
        let resources = &self.ctx.policy.resources;
        let limits = ParseLimits {
            // No nodes are made of what is read.
            nodes: None,
            depth: resources.max_xml_depth,
            namespace_bindings: resources.max_xml_namespace_bindings,
        };
        EventReader::new(text, limits, resources.max_streamed_markup_bytes)
            .map_err(|error| self.refused(error))
    }

    fn prologue(&self, input: StreamedInput<'s>) -> Result<Prologue<'s>, DsigError> {
        let wanted = match self.ctx.signature_selection {
            SignatureSelection::FirstDocumentSignature => Wanted::First,
            SignatureSelection::FirstSignatureUnderId(id) => Wanted::FirstUnder(id),
            SignatureSelection::UniqueDocumentSignature | SignatureSelection::Exact(_) => {
                Wanted::Only
            }
        };
        let reader = self.events(self.begin(input, true)?)?;
        Prologue::read(
            reader,
            wanted,
            self.ctx.id_attributes,
            &self.ctx.policy.resources,
        )
        .map_err(|stop| self.stopped(stop))
    }

    /// Parses the signature and the tags around it.
    fn held_document(
        &self,
        prologue: &mut Prologue<'_>,
        transforms: &TransformExecutionBudget,
    ) -> Result<XmlDocument, DsigError> {
        let xml = core::mem::take(&mut prologue.document);
        self.ctx
            .policy
            .resources
            .validate_xml_document_len(xml.len())?;
        XmlDocument::parse_with_settings_and_budget(xml, self.settings, transforms.xml_parse_work())
            .map_err(|error| map_document_parse_error(error, self.settings))
    }

    fn stopped(&self, stop: Stop<DsigError>) -> DsigError {
        match stop {
            Stop::Reading(Failure::Characters(error)) => error,
            Stop::Reading(Failure::Markup) => {
                too_long_markup(self.ctx.policy.resources.max_streamed_markup_bytes)
            }
            Stop::Reading(Failure::Document(error)) => self.refused(error),
            Stop::Namespace(error) => DsigError::Canonicalization(error),
            Stop::AnotherSignature => DsigError::InvalidStructure {
                reason: "Signature must appear exactly once in document",
            },
            Stop::Manifest => NotStreamable::Manifest.into(),
        }
    }

    fn refused(&self, error: ParseError) -> DsigError {
        if error == ParseError::DtdDetected && self.settings.allow_dtd {
            return NotStreamable::DocumentType.into();
        }
        map_document_parse_error(XmlDocumentError::Parse(error), self.settings)
    }

    /// Reads the document again from its start: the text held, or the source
    /// if the policy permits that. Returns the digest it has to match then.
    fn again(
        &self,
        mut text: StreamedText<'s>,
    ) -> Result<(StreamedText<'s>, Option<DigestOutput>), DsigError> {
        if text.is_held() {
            return Ok((text.start_over(), None));
        }
        let maximum = self.ctx.policy.resources.max_streamed_prefix_bytes;
        match self.ctx.policy.xml.streaming_source_replay {
            StreamingSourceReplay::Forbid => {
                return Err(PolicyViolation::SourceReplayForbidden { maximum }.into());
            }
            StreamingSourceReplay::AllowOnce => {}
        }
        if !text.is_rereadable() {
            return Err(DsigError::SourceReadOnce { maximum });
        }
        let (first, input) = text.finish()?;
        let StreamedInput::Rereadable(source) = input else {
            unreachable!("the source can be read again");
        };
        source.restart().map_err(DsigError::Source)?;
        text = self.begin(StreamedInput::Rereadable(source), false)?;
        Ok((text, Some(first)))
    }
}

/// Digests what the References of an authenticated signature cover.
struct Reading<'o, 's, 'a> {
    operation: &'o Operation<'s, 'a>,
    signature: NodeId,
    /// The document from the end of the signature on, until it is read.
    unread: RefCell<Option<Prologue<'s>>>,
    read: RefCell<Option<WholeRead>>,
}

/// What reading the whole document found.
struct WholeRead {
    references: Vec<Read>,
    document: DigestOutput,
    reread: bool,
}

/// What it found for one Reference.
#[derive(Default)]
struct Read {
    evidence: StreamedReference,
    /// Absent when the Reference does not refer into the document.
    coverage: Option<ReferenceCoverage>,
    /// Absent when the small document holds what the Reference covers, or
    /// decides that it covers nothing.
    digest: Option<Result<ReferenceDigest, ReferenceProcessingError>>,
}

impl VerificationCapture for Reading<'_, '_, '_> {
    fn authenticated(
        &self,
        references: &[Reference],
        resolver: &UriReferenceResolver<'_>,
        budgets: &VerificationOperationBudgets<'_>,
    ) -> Result<(), DsigError> {
        let read = self.read_whole(references, resolver, budgets)?;
        *self.read.borrow_mut() = read;
        Ok(())
    }

    fn streamed_digest(
        &self,
        set: ReferenceSet,
        index: usize,
    ) -> Option<Result<ReferenceDigest, ReferenceProcessingError>> {
        debug_assert_eq!(set, ReferenceSet::SignedInfo, "Manifests were refused");
        let mut read = self.read.borrow_mut();
        read.as_mut()?.references.get_mut(index)?.digest.take()
    }

    fn digest_value(&self, _: ReferenceSet, index: usize, digest: &DigestOutput) {
        if let Some(read) = self.read.borrow_mut().as_mut()
            && let Some(read) = read.references.get_mut(index)
        {
            read.evidence.digest = Some(*digest);
        }
    }
}

impl<'s> Reading<'_, 's, '_> {
    /// What was read, after reading what the signature did not ask for.
    fn finish(
        self,
        resolver: &UriReferenceResolver<'_>,
        budgets: &VerificationOperationBudgets<'_>,
    ) -> Result<WholeRead, DsigError> {
        let read = self.read_whole(&[], resolver, budgets)?;
        Ok(read
            .or(self.read.into_inner())
            .expect("the document is read once"))
    }

    /// Reads the rest of the document, and its start again if `references`
    /// cover any of it. `None` if it was read before.
    fn read_whole(
        &self,
        references: &[Reference],
        resolver: &UriReferenceResolver<'_>,
        budgets: &VerificationOperationBudgets<'_>,
    ) -> Result<Option<WholeRead>, DsigError> {
        let Some(prologue) = self.unread.take() else {
            return Ok(None);
        };
        let ctx = self.operation.ctx;
        // Without References to follow, no Manifest is authenticated either.
        let refuses_manifests =
            !references.is_empty() && ctx.policy.manifest_processing == ManifestProcessing::Process;
        if refuses_manifests && prologue.manifest {
            return Err(NotStreamable::Manifest.into());
        }
        let parts = references
            .iter()
            .enumerate()
            .map(|(index, reference)| Part::of(index, reference, &prologue, ctx, budgets))
            .collect::<Result<Vec<_>, _>>()?;
        let relied = resolver.relied_ids();
        let mut once: Vec<&str> = relied.iter().map(String::as_str).collect();
        if let SignatureSelection::FirstSignatureUnderId(id) = ctx.signature_selection {
            once.push(id);
        }

        let charge = |bytes| budgets.canonicalized.charge_policy(bytes);
        // An invalid signature needs nothing from the document a second time.
        let again = parts
            .iter()
            .flatten()
            .any(|part| part.place == Place::Before)
            || !parts.is_empty() && once.iter().any(|id| prologue.ids.get(id).is_none());
        let met = |id: &str| {
            if again {
                return Occurrence::None;
            }
            prologue
                .ids
                .get(id)
                .map_or(Occurrence::One, |met| met.times)
        };
        let mut targets = Vec::with_capacity(parts.len() + once.len());
        for part in parts.iter().flatten() {
            let mut target = part.target(ctx, &budgets.transforms, &charge)?;
            if let Some(id) = &part.id {
                target.met = met(id);
            }
            targets.push(target);
        }
        for &id in &once {
            let mut target = Target::new(Some(id), None);
            target.met = met(id);
            targets.push(target);
        }

        let place = HeldPlace {
            signature: self.signature,
            element: prologue.element.clone(),
            offset: prologue.offset,
            units: prologue.units,
        };
        let (document, reread) =
            self.walk(prologue, &mut targets, again, refuses_manifests, budgets)?;

        let mut targets = targets.into_iter();
        let references = parts
            .iter()
            .map(|part| {
                let Some(part) = part else {
                    return Read::default();
                };
                let target = targets.next().expect("every part has a target");
                part.read(target, resolver, &place)
            })
            .collect();
        for (target, id) in targets.zip(once) {
            if target.met == Occurrence::One {
                continue;
            }
            return Err(
                if ctx.signature_selection == SignatureSelection::FirstSignatureUnderId(id) {
                    DsigError::SelectedNodeUnavailable { id: id.to_owned() }
                } else {
                    DsigError::InvalidStructure {
                        reason: "a key reference's target is ambiguous",
                    }
                },
            );
        }
        Ok(Some(WholeRead {
            references,
            document,
            reread,
        }))
    }

    /// Reads to the end of the document and passes the targets on. Returns
    /// the digest of the document, and whether its source was read twice.
    fn walk(
        &self,
        prologue: Prologue<'s>,
        targets: &mut [Target<'_, Digesting<'_>>],
        again: bool,
        refuses_manifests: bool,
        budgets: &VerificationOperationBudgets<'_>,
    ) -> Result<(DigestOutput, bool), DsigError> {
        let operation = self.operation;
        let Prologue {
            reader,
            open,
            positions,
            selected,
            ..
        } = prologue;
        let (reader, positions, first) = if again {
            let (text, first) = operation.again(reader.into_characters())?;
            (operation.events(text)?, Positions::new(), first)
        } else {
            (reader, positions, None)
        };
        let mut walk = Walk {
            reader,
            targets,
            registrations: operation.ctx.id_attributes,
            selected: Some(selected),
            refuses_manifests,
            xml_base: budgets.transforms.xml_base_resolution(),
            positions,
        };
        if again {
            walk.whole()
        } else {
            walk.rest(&open)
        }
        .map_err(|stop| operation.stopped(stop))?;
        let (digest, _) = walk.reader.into_characters().finish()?;
        if first.is_some_and(|first| *first != *digest) {
            return Err(DsigError::SourceChanged);
        }
        Ok((digest, first.is_some()))
    }
}

/// Where what a Reference covers lies.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// In the signature, so the small document has it.
    Held,
    /// Nowhere, because the ID is ambiguous.
    Nowhere,
    /// Before or around the signature, or perhaps so.
    Before,
    /// After the signature, if anywhere.
    After,
}

/// What one Reference covers in the document, and how it is digested.
struct Part {
    /// `None` for the whole document.
    id: Option<String>,
    place: Place,
    /// `None` if the text nodes are decoded.
    canonical: Option<C14nAlgorithm>,
    enveloped: bool,
    decoders: usize,
    algorithm: crate::xmldsig::DigestAlgorithm,
    coverage: ReferenceCoverage,
}

impl Part {
    /// `None` if the Reference covers nothing in the document.
    fn of(
        index: usize,
        reference: &Reference,
        prologue: &Prologue<'_>,
        ctx: &VerifyContext<'_>,
        budgets: &VerificationOperationBudgets<'_>,
    ) -> Result<Option<Self>, DsigError> {
        let Some(uri) = reference.uri.as_deref() else {
            return Ok(None);
        };
        let refused = |transform: &Transform| {
            DsigError::from(NotStreamable::Transforms {
                reference: index,
                algorithm: transform.algorithm_uri().to_owned(),
            })
        };
        if !dereferences_in_document(uri) {
            // A resource is digested as it is, or decoded once.
            let refusal = reference
                .transforms
                .iter()
                .enumerate()
                .find(|(step, transform)| {
                    *step > 0 || !matches!(transform, Transform::Base64Decode)
                });
            return refusal.map_or(Ok(None), |(_, transform)| Err(refused(transform)));
        }
        let semantics = ctx.policy.transforms.same_document_id_semantics;
        let fragment = uri.strip_prefix('#').map(|fragment| {
            UriReferenceResolver::normalize_fragment(
                fragment,
                Some(budgets.transforms.node_set_materialization()),
                semantics,
            )
        });
        let (id, comments) = match fragment {
            None => (None, false),
            Some(Ok(fragment)) if is_xpointer_root(&fragment) => (None, true),
            Some(Ok(fragment)) => match UriReferenceResolver::id_fragment(&fragment, semantics) {
                Some((id, comments)) => (Some(id.to_owned()), comments),
                // The small document gives the same refusal.
                None => return Ok(None),
            },
            Some(Err(_)) => return Ok(None),
        };
        let place = id
            .as_deref()
            .map_or(Place::Before, |id| match prologue.ids.get(id) {
                Some(met) => match met.times {
                    Occurrence::None => Place::After,
                    Occurrence::One if met.inside => Place::Held,
                    Occurrence::One => Place::Before,
                    Occurrence::Several => Place::Nowhere,
                },
                None => Place::Before,
            });

        let mut part = Self {
            id,
            place,
            canonical: None,
            enveloped: false,
            decoders: 0,
            algorithm: reference.digest_method,
            coverage: element_coverage(&reference.transforms),
        };
        let mut octets = false;
        for transform in &reference.transforms {
            match transform {
                Transform::Enveloped if !octets => part.enveloped = true,
                Transform::C14n(algorithm) if !octets => {
                    part.canonical = Some(algorithm.clone());
                    octets = true;
                }
                Transform::Base64Decode => {
                    part.decoders += 1;
                    octets = true;
                }
                transform => return Err(refused(transform)),
            }
        }
        if !octets {
            part.canonical = C14nAlgorithm::from_uri(DEFAULT_IMPLICIT_C14N_URI);
        }
        if !comments {
            part.canonical = part.canonical.map(C14nAlgorithm::without_comments);
        }
        Ok(Some(part))
    }

    fn target<'t>(
        &'t self,
        ctx: &'t VerifyContext<'_>,
        budget: &'t TransformExecutionBudget,
        charge: &'t dyn Fn(usize) -> Result<(), PolicyViolation>,
    ) -> Result<Target<'t, Digesting<'t>>, DsigError> {
        let passing = match self.place {
            Place::Held | Place::Nowhere => None,
            Place::Before | Place::After => {
                let request = DigestRequest {
                    provider: ctx.provider,
                    algorithm: self.algorithm,
                    retain_pre_digest: ctx.store_pre_digest.signed_info_references(),
                    retention: RetainedCharge::Every(charge),
                    empty_input: ctx.policy.transforms.empty_digest_input,
                };
                Some(Passing {
                    form: self.canonical.as_ref().map_or(Form::Text, |algorithm| {
                        Form::Canonical(StreamedCanonicalizer::new(algorithm))
                    }),
                    enveloped: self.enveloped,
                    sink: Digesting {
                        digest: OctetDigest::begin(request, budget, self.decoders)
                            .map_err(ReferenceProcessingError::from)?,
                        canonical: self.canonical.is_some(),
                        budget,
                        failure: None,
                        refusal: None,
                    },
                })
            }
        };
        Ok(Target::new(self.id.as_deref(), passing))
    }

    /// What the reading found, now that all of the document was read.
    fn read(
        &self,
        target: Target<'_, Digesting<'_>>,
        resolver: &UriReferenceResolver<'_>,
        place: &HeldPlace,
    ) -> Read {
        if let Some(id) = &self.id
            && target.met != Occurrence::One
        {
            return Read {
                digest: Some(Err(ReferenceProcessingError::UriDereference(
                    TransformError::ElementNotFound(id.clone()),
                ))),
                // The small document may hold one of several elements.
                coverage: Some(ReferenceCoverage::TransformedData),
                ..Read::default()
            };
        }
        let held = || {
            let node = resolver.node_for_id(self.id.as_deref()?)?;
            Some(place.of(node))
        };
        Read {
            digest: target.passing.map(|passing| passing.sink.finish()),
            evidence: StreamedReference {
                element: target.element.or_else(held),
                digest: None,
            },
            coverage: Some(self.coverage),
        }
    }
}

/// Where the signature lies in the document it was held from.
struct HeldPlace {
    signature: NodeId,
    element: StreamedElement,
    /// Its place in the small document.
    offset: usize,
    units: Units,
}

impl HeldPlace {
    /// The place of `node`, which the signature holds.
    fn of(&self, node: Node<'_, '_>) -> StreamedElement {
        let mut inner: Vec<_> = node
            .ancestors()
            .take_while(|node| node.id() != self.signature)
            .map(|node| {
                let mut position = 1;
                let mut sibling = node.prev_sibling();
                while let Some(node) = sibling {
                    position += u64::from(node.is_element());
                    sibling = node.prev_sibling();
                }
                StreamedPathStep {
                    namespace: node.tag_name().namespace().map(ToOwned::to_owned),
                    local_name: node.tag_name().name().to_owned(),
                    position,
                }
            })
            .collect();
        inner.reverse();
        let mut path = self.element.path.clone();
        path.append(&mut inner);

        let text = node.document().input_text();
        let range = node.range();
        let start = self.element.bytes.start + self.units.width(&text[self.offset..range.start]);
        StreamedElement {
            path,
            bytes: start..start + self.units.width(&text[range]),
        }
    }
}

/// Takes the content one Reference covers into its digest.
struct Digesting<'t> {
    digest: OctetDigest<'t>,
    /// Whether the content is canonical octets, not text to decode.
    canonical: bool,
    budget: &'t TransformExecutionBudget,
    /// Why the last write failed.
    failure: Option<ReferenceDigestError>,
    /// Why nothing more is taken.
    refusal: Option<ReferenceProcessingError>,
}

impl Digesting<'_> {
    fn take(&mut self, octets: &[u8]) -> Result<(), ReferenceDigestError> {
        if self.canonical {
            self.budget.charge_streamed_c14n(octets.len())?;
        }
        self.digest.update(octets)
    }

    fn finish(self) -> Result<ReferenceDigest, ReferenceProcessingError> {
        match self.refusal {
            Some(refusal) => Err(refusal),
            None => Ok(self.digest.finish()?),
        }
    }
}

impl ByteSink for Digesting<'_> {
    fn write_bytes(&mut self, octets: &[u8]) -> Result<(), C14nError> {
        self.take(octets).map_err(|error| {
            self.failure = Some(error);
            C14nError::OutputRefused
        })
    }
}

impl Content for Digesting<'_> {
    type Error = DsigError;

    fn refuse(&mut self, error: C14nError) -> Result<(), DsigError> {
        let error = self.failure.take().map_or_else(
            || ReferenceProcessingError::Transform(self.budget.c14n_refusal(error)),
            ReferenceProcessingError::from,
        );
        // Only the outcome of this Reference lets the others go on.
        if error.reference_failure(0).is_none() {
            return Err(error.into());
        }
        self.refusal = Some(error);
        Ok(())
    }
}
