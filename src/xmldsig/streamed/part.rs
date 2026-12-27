//! What one Reference covers in a document that is read, and its digest.

use alloc::{borrow::ToOwned, string::String};

use super::NotStreamable;
use super::error::StreamingError;
use super::walk::{Content, Form, Passing, Target};
use crate::c14n::serialize::streamed::StreamedCanonicalizer;
use crate::c14n::sink::ByteSink;
use crate::c14n::{C14nAlgorithm, C14nError};
use crate::policy::SameDocumentIdSemantics;
use crate::xmldsig::DigestAlgorithm;
use crate::xmldsig::transforms::{
    DEFAULT_IMPLICIT_C14N_URI, DigestRequest, OctetDigest, ReferenceDigest, ReferenceDigestError,
    Transform, TransformExecutionBudget,
};
use crate::xmldsig::uri::{UriReferenceResolver, dereferences_in_document, is_xpointer_root};

/// The Reference at an index of `SignedInfo`, as it was parsed.
pub(crate) struct ParsedReference<'r> {
    pub(crate) index: usize,
    pub(crate) uri: &'r str,
    pub(crate) transforms: &'r [Transform],
    pub(crate) algorithm: DigestAlgorithm,
}

impl ParsedReference<'_> {
    fn refused(&self, transform: &Transform) -> NotStreamable {
        NotStreamable::Transforms {
            reference: self.index,
            algorithm: transform.algorithm_uri().to_owned(),
        }
    }
}

/// What one Reference covers in the document, and how it is digested.
pub(crate) struct Part {
    /// `None` for the whole document.
    pub(crate) id: Option<String>,
    /// `None` if the text nodes are decoded.
    canonical: Option<C14nAlgorithm>,
    enveloped: bool,
    decoders: usize,
    pub(crate) algorithm: DigestAlgorithm,
}

impl Part {
    /// `None` if the Reference covers nothing in the document, which its tree
    /// would say as well. A transform that needs the tree is refused.
    pub(crate) fn of(
        reference: &ParsedReference<'_>,
        semantics: SameDocumentIdSemantics,
        budget: &TransformExecutionBudget,
    ) -> Result<Option<Self>, NotStreamable> {
        if !dereferences_in_document(reference.uri) {
            // A resource is digested as it is, or decoded once.
            let refusal = reference
                .transforms
                .iter()
                .enumerate()
                .find(|(step, transform)| {
                    *step > 0 || !matches!(transform, Transform::Base64Decode)
                });
            return refusal.map_or(Ok(None), |(_, transform)| Err(reference.refused(transform)));
        }
        let fragment = reference.uri.strip_prefix('#').map(|fragment| {
            UriReferenceResolver::normalize_fragment(
                fragment,
                Some(budget.node_set_materialization()),
                semantics,
            )
        });
        let (id, comments) = match fragment {
            None => (None, false),
            Some(Ok(fragment)) if is_xpointer_root(&fragment) => (None, true),
            Some(Ok(fragment)) => match UriReferenceResolver::id_fragment(&fragment, semantics) {
                Some((id, comments)) => (Some(id.to_owned()), comments),
                None => return Ok(None),
            },
            Some(Err(_)) => return Ok(None),
        };

        let mut part = Self {
            id,
            canonical: None,
            enveloped: false,
            decoders: 0,
            algorithm: reference.algorithm,
        };
        let mut octets = false;
        for transform in reference.transforms {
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
                transform => return Err(reference.refused(transform)),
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

    /// Digests what the Reference covers as `request` asks. A failure that
    /// `concerns_one` holds for lets the other References go on.
    pub(crate) fn target<'t>(
        &'t self,
        request: DigestRequest<'t>,
        budget: &'t TransformExecutionBudget,
        concerns_one: fn(&ReferenceDigestError) -> bool,
    ) -> Result<Target<'t, Digesting<'t>>, ReferenceDigestError> {
        let passing = Passing {
            form: self.canonical.as_ref().map_or(Form::Text, |algorithm| {
                Form::Canonical(StreamedCanonicalizer::new(algorithm))
            }),
            enveloped: self.enveloped,
            sink: Digesting {
                digest: OctetDigest::begin(request, budget, self.decoders)?,
                canonical: self.canonical.is_some(),
                budget,
                concerns_one,
                failure: None,
                refusal: None,
            },
        };
        Ok(Target::new(self.id.as_deref(), Some(passing)))
    }
}

/// Takes the content one Reference covers into its digest.
pub(crate) struct Digesting<'t> {
    digest: OctetDigest<'t>,
    /// Whether the content is canonical octets, not text to decode.
    canonical: bool,
    budget: &'t TransformExecutionBudget,
    concerns_one: fn(&ReferenceDigestError) -> bool,
    /// Why the last write failed.
    failure: Option<ReferenceDigestError>,
    /// Why nothing more is taken.
    refusal: Option<ReferenceDigestError>,
}

impl Digesting<'_> {
    fn take(&mut self, octets: &[u8]) -> Result<(), ReferenceDigestError> {
        if self.canonical {
            self.budget.charge_streamed_c14n(octets.len())?;
        }
        self.digest.update(octets)
    }

    pub(crate) fn finish(self) -> Result<ReferenceDigest, ReferenceDigestError> {
        match self.refusal {
            Some(refusal) => Err(refusal),
            None => self.digest.finish(),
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
    type Error = StreamingError;

    fn refuse(&mut self, error: C14nError) -> Result<(), StreamingError> {
        let error = self
            .failure
            .take()
            .unwrap_or_else(|| ReferenceDigestError::Transform(self.budget.c14n_refusal(error)));
        if !(self.concerns_one)(&error) {
            return Err(error.into());
        }
        self.refusal = Some(error);
        Ok(())
    }
}
