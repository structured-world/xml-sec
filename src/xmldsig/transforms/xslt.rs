//! XSLT transform adapter (`XMLDSig` 1.1 section 6.6.5).
//!
//! <https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-XSLT>

use std::cell::Cell;
use std::sync::Arc;

use super::{ExecutionData, TransformError, TransformExecutionBudget, TransformScratch};
use crate::c14n::scratch::Bytes as _;
use crate::c14n::scratch::List as _;
use crate::c14n::xml_base::XmlBaseResolutionBudget;
use crate::document::{DocumentParseSettings, XmlDocumentError, XmlParseWorkBudget};
use crate::policy::{PolicyViolation, ResourcePolicy, XsltStylesheetSemantics, resource_name};
use crate::xml::dom::storage::Storage as DomStorage;
use crate::xmldsig::ExternalUriLocation;
use crate::xmldsig::uri::ExternalResourceBudget;
use crate::xslt::{
    BudgetKind, CompileBudget, Compiler, Document, Error, ExecutionBudget, ExecutionEnvironment,
    ExecutionOptions, ExecutionUsage, NoResolver, Parameters, ParseBudget, ParseUsage, Reported,
    Resolver, UnboundPrefixLists,
};
use resources::{Access, Refusal, XmlInput};

pub(crate) mod resources;
mod source;
#[cfg(test)]
mod tests;

/// Work kinds that `ResourcePolicy::max_xslt_work` bounds independently.
const WORK_KINDS: [BudgetKind; 9] = [
    BudgetKind::XPathEvaluations,
    BudgetKind::XPathOperations,
    BudgetKind::ExtensionOperations,
    BudgetKind::PatternEvaluations,
    BudgetKind::TemplateApplications,
    BudgetKind::SortComparisons,
    BudgetKind::KeyEntries,
    BudgetKind::ResultNodes,
    BudgetKind::Messages,
];

// `XsltUsage` keeps one count per work kind and one for serialization.
const _: () = assert!(super::XSLT_WORK_COUNTERS == WORK_KINDS.len() + 1);

fn admitted(usage: &ExecutionUsage, kind: BudgetKind) -> usize {
    match kind {
        BudgetKind::XPathEvaluations => usage.xpath_evaluations,
        BudgetKind::XPathOperations => usage.xpath_operations,
        BudgetKind::ExtensionOperations => usage.extension_operations,
        BudgetKind::PatternEvaluations => usage.pattern_evaluations,
        BudgetKind::TemplateApplications => usage.template_applications,
        BudgetKind::SortComparisons => usage.sort_comparisons,
        BudgetKind::KeyEntries => usage.key_entries,
        BudgetKind::ResultNodes => usage.result_nodes,
        BudgetKind::Messages => usage.messages,
        _ => 0,
    }
}

/// The `xsl:stylesheet` parameter of an XSLT transform, kept as the markup the
/// `<Transform>` element contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XsltStylesheet {
    source: String,
    parsed: Option<ParsedStylesheet>,
}

/// The stylesheet element of a parsed `<Transform>`, serialized from the tree.
///
/// Entity references and character references are already replaced, so the
/// stylesheet compiles without the document's DTD (XML 1.0 section 4.4).
/// <https://www.w3.org/TR/2008/REC-xml-20081126/#entproc>
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedStylesheet {
    /// The stylesheet with the namespace declarations written on its elements.
    document: String,
    /// Declarations in scope at the `<Transform>` that the stylesheet element does
    /// not make itself, serialized as attributes.
    inherited: String,
    /// Offset in `document` just after the stylesheet element's name.
    at: usize,
    /// The `xml:base` values of the `<Transform>` and its ancestors, outermost
    /// first, as written: the specification semantics compiles the
    /// stylesheet under their effective base (XSLT 1.0 section 12.1),
    /// resolved within the running operation's XML Base limits; the
    /// libxmlsec1 semantics never resolve them.
    bases: Vec<String>,
    /// The `<Transform>` or an ancestor has an `xml:base` the reading did not
    /// copy, as libxmlsec1's does not: the stylesheet cannot run under the
    /// specification semantics, which compile under it.
    uncopied_base: bool,
}

impl ParsedStylesheet {
    /// The stylesheet document `semantics` compiles.
    ///
    /// The stylesheet is an element of the signed document: every namespace in
    /// scope at it, including those declared on its ancestors (Namespaces in XML
    /// 1.0 section 6.1), is a namespace node of its elements that literal result
    /// elements copy (XSLT 1.0 section 7.1.1), and an ancestor's `xml:space`
    /// applies to its whitespace (XSLT 1.0 section 3.4). libxmlsec1 compiles the
    /// element with only what is written inside it.
    /// <https://www.w3.org/TR/1999/REC-xslt-19991116#literal-result-element>
    fn text(&self, semantics: XsltStylesheetSemantics) -> std::borrow::Cow<'_, str> {
        match semantics {
            XsltStylesheetSemantics::Specification if !self.inherited.is_empty() => {
                let (head, tail) = self.document.split_at(self.at);
                std::borrow::Cow::Owned([head, &self.inherited, tail].concat())
            }
            _ => std::borrow::Cow::Borrowed(&self.document),
        }
    }
}

/// Why a parameter yields no stylesheet document.
#[derive(Debug)]
enum Unavailable {
    /// The `<Transform>` holds no stylesheet element.
    Missing,
    /// Serializing it needs this many bytes, more than the workspace grants.
    Exceeds(usize),
    /// The query refused the work of serializing it.
    Refused(TransformError),
}

impl Unavailable {
    fn with_held(self, held: usize) -> Self {
        match self {
            Self::Exceeds(needed) => Self::Exceeds(held.saturating_add(needed)),
            error => error,
        }
    }
}

impl From<usize> for Unavailable {
    /// A [`Bounded`] refusal, which carries the length that would exceed its limit.
    fn from(needed: usize) -> Self {
        Self::Exceeds(needed)
    }
}

impl From<TransformError> for Unavailable {
    fn from(error: TransformError) -> Self {
        Self::Refused(error)
    }
}

/// An XSLT transform parameter as the executor reads it.
#[derive(Clone, Copy)]
pub(crate) enum XsltParameter<'a> {
    /// A stylesheet held by an owned transform.
    Stylesheet(&'a XsltStylesheet),
    /// The `<Transform>` element of a parsed document.
    Transform(crate::xml::dom::Node<'a, 'a>),
}

impl XsltParameter<'_> {
    /// Bytes a stylesheet parsed from a signature keeps for the whole operation.
    /// Markup given to `XsltStylesheet::new` belongs to
    /// the caller; a `<Transform>` read in place keeps nothing.
    fn carried_bytes(self) -> usize {
        match self {
            Self::Stylesheet(XsltStylesheet {
                source,
                parsed: Some(parsed),
            }) => {
                source.capacity()
                    + parsed.document.capacity()
                    + parsed.inherited.capacity()
                    + parsed.bases_capacity()
            }
            _ => 0,
        }
    }

    /// The base URI the stylesheet is compiled under: under the
    /// specification semantics the effective `xml:base` of its
    /// `<Transform>`, against which `document()`, `xsl:import` and
    /// `xsl:include` resolve relative references (XSLT 1.0 sections 12.1 and
    /// 2.6); none under libxmlsec1's, which compiles the content alone. The
    /// `xml:base` values resolve under `document_base`, the base URI of the
    /// document the `<Transform>` was retrieved in, when there is one. With
    /// it, the number of `xml:base` values it was resolved from.
    fn base<S: crate::c14n::scratch::Scratch>(
        self,
        document_base: Option<&str>,
        budget: &crate::c14n::xml_base::XmlBaseResolutionBudget,
        scratch: &S,
    ) -> Result<Option<(S::Text, usize)>, crate::c14n::C14nError> {
        match self {
            Self::Stylesheet(XsltStylesheet {
                parsed: Some(parsed),
                ..
            }) => crate::c14n::xml_base::resolve_xml_base_chain_in(
                &parsed.bases,
                document_base,
                budget,
                scratch,
            ),
            // Markup built with `XsltStylesheet::new` has no placement: it runs
            // so only in a standalone chain. Signing never digests it this way,
            // as it reads every `<Transform>` back from the template it is
            // placed in (`from_parsed`), with the bases verification sees.
            Self::Stylesheet(_) => crate::c14n::xml_base::resolve_xml_base_chain_in(
                &[],
                document_base,
                budget,
                scratch,
            ),
            Self::Transform(transform) => crate::c14n::xml_base::effective_xml_base_in(
                transform,
                document_base,
                budget,
                scratch,
            ),
        }
    }

    /// [`Self::base`] resolved within what the workspace still admits beside
    /// what the parameter carries and the `live` bytes the transform's input
    /// holds, with the bytes the parameter, the input and the kept base hold
    /// together.
    ///
    /// The resolution copies inherited values before later ones replace them,
    /// so its storage is a private account limited to that room, reserved from
    /// the query's memory while it runs; its work is the query's. The base it
    /// keeps stays reserved from the query until the transform ends.
    fn held_base<S: TransformScratch>(
        self,
        (semantics, document_base): (XsltStylesheetSemantics, Option<&str>),
        operation: &super::TransformExecutionBudget,
        live: usize,
        scratch: &S,
    ) -> Result<(Option<HeldBase<S>>, usize), TransformError> {
        use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
        let allowance = &*operation.xslt;
        let budget = operation.xml_base_resolution();
        let occupied = self
            .carried_bytes()
            .checked_add(live)
            .ok_or_else(|| allowance.workspace_error(usize::MAX))?;
        if semantics != XsltStylesheetSemantics::Specification {
            return Ok((None, occupied));
        }
        if let Self::Stylesheet(XsltStylesheet {
            parsed: Some(parsed),
            ..
        }) = self
            && parsed.uncopied_base
        {
            // Read without its inherited base, it would resolve its relative
            // references against a base the specification does not give it.
            return Err(TransformError::UnsupportedTransform(
                "an XSLT stylesheet read under the libxmlsec1 semantics runs under them only"
                    .into(),
            ));
        }
        let room = allowance
            .max_workspace
            .checked_sub(occupied)
            .ok_or_else(|| allowance.workspace_error(occupied))?;
        let (reservation, granted) = scratch.reserve_workspace(room)?;
        let storage = Memory::new(std::sync::Arc::new(MemoryAccount::new(
            granted,
            scratch.work_remaining(),
        )));
        let resolved = self.base(
            document_base,
            budget,
            &crate::c14n::scratch::Accounted(&storage),
        );
        // The private account admitted at most the query's remainder.
        scratch.charge(storage.work_used())?;
        drop(reservation);
        let text = match resolved {
            Ok(text) => text,
            Err(error) => {
                return Err(match error {
                    // The room was the workspace's: past it is past the workspace.
                    crate::c14n::C14nError::SharedExecution(MemoryError::LimitExceeded)
                        if granted == room =>
                    {
                        // The workspace limit stays within its hard ceiling, far below
                        // `usize::MAX`; the copy needed more than all of it.
                        allowance.workspace_error(allowance.max_workspace + 1)
                    }
                    error => crate::c14n::xml_base::xml_base_policy_error(&error).map_or_else(
                        || TransformError::from(error),
                        super::super::uri::map_xml_base_resolution_error,
                    ),
                });
            }
        };
        // What the private account still holds is the kept base alone.
        let kept = storage.used();
        let Some((text, components)) = text else {
            return Ok((None, occupied));
        };
        let (reservation, admitted) = scratch.reserve_workspace(kept)?;
        if admitted < kept {
            return Err(crate::c14n::C14nError::SharedExecution(MemoryError::LimitExceeded).into());
        }
        // The kept base fit the room the workspace left beside `occupied`.
        Ok((
            Some(HeldBase {
                text,
                components,
                held: kept,
                _reservation: reservation,
            }),
            occupied + kept,
        ))
    }
}

/// The base URI a stylesheet compiles under, with the query memory it holds.
struct HeldBase<S: TransformScratch> {
    text: structured_asn1::memory::OwnedText<structured_asn1::memory::Memory>,
    /// The `xml:base` values the base was resolved from, which the
    /// stylesheet's own declarations continue.
    components: usize,
    /// The query memory the base holds, reserved apart from the engine's lease.
    held: usize,
    _reservation: S::Reservation,
}

impl<S: TransformScratch> HeldBase<S> {
    /// The base and the values it was resolved from, as compiling takes them.
    fn compile_base(&self) -> (&str, usize) {
        (self.text.as_str(), self.components)
    }
}

impl ParsedStylesheet {
    /// The bytes the kept `xml:base` values hold.
    fn bases_capacity(&self) -> usize {
        self.bases.capacity() * std::mem::size_of::<String>()
            + self.bases.iter().map(String::capacity).sum::<usize>()
    }
}

impl XsltStylesheet {
    /// Accept stylesheet markup for a signature template.
    ///
    /// The markup is written into the `<Transform>` element unchanged and is
    /// compiled as its own document, so it must be valid element content holding
    /// exactly one `xsl:stylesheet` or `xsl:transform` element.
    ///
    /// # Errors
    ///
    /// [`TransformError::XmlParse`] for markup that is not well-formed element
    /// content, and [`TransformError::UnsupportedTransform`] when it does not
    /// hold exactly that element outside comments, processing instructions and
    /// whitespace.
    ///
    /// # Examples
    ///
    /// ```
    /// use xml_sec::xmldsig::{Transform, XsltStylesheet};
    ///
    /// let stylesheet = XsltStylesheet::new(
    ///     r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"/>"#,
    /// )?;
    /// let transform = Transform::Xslt(stylesheet);
    /// # let _ = transform;
    /// # Ok::<(), xml_sec::xmldsig::TransformError>(())
    /// ```
    pub fn new(source: impl Into<String>) -> Result<Self, TransformError> {
        let source = source.into();
        let wrapped = format!("<transform>{source}</transform>");
        let document = crate::xml::dom::Document::parse(&wrapped)
            .map_err(|error| TransformError::XmlParse(XmlDocumentError::Parse(error)))?;
        let mut elements = 0usize;
        for child in document.root_element().children() {
            if child.is_element() {
                elements += if is_stylesheet_element(child) { 1 } else { 2 };
            } else if child.is_text()
                && !child
                    .text()
                    .is_some_and(super::super::whitespace::is_xml_whitespace_only)
            {
                elements = usize::MAX;
                break;
            }
        }
        if elements != 1 {
            return Err(TransformError::UnsupportedTransform(
                "XSLT stylesheet must be one element".into(),
            ));
        }
        Ok(Self {
            source,
            parsed: None,
        })
    }

    /// The stylesheet of a parsed `<Transform>`, whose markup is already
    /// element content, read for `semantics`: the inherited `xml:base` values
    /// are copied only under the specification semantics, the one that
    /// compiles under them; read under libxmlsec1's, the stylesheet records
    /// that it had some, and refuses to run under the specification's.
    pub(super) fn from_parsed(
        transform: crate::xml::dom::Node<'_, '_>,
        allowance: &Allowance,
        semantics: XsltStylesheetSemantics,
    ) -> Result<Self, TransformError> {
        let limit = allowance.max_workspace;
        let parsed = ParsedStylesheet::from_transform(
            transform,
            limit,
            (
                Inheritance::Separate,
                semantics == XsltStylesheetSemantics::Specification,
            ),
            &mut |units| allowance.serialize(units),
        )
        .map_err(|error| match error {
            Unavailable::Exceeds(needed) => allowance.workspace_error(needed),
            Unavailable::Refused(error) => error,
            Unavailable::Missing => {
                TransformError::UnsupportedTransform("XSLT transform requires a stylesheet".into())
            }
        })?;
        Ok(Self {
            source: String::new(),
            parsed: Some(parsed),
        })
    }

    /// Self-contained stylesheet markup under specification semantics.
    ///
    /// Caller-provided markup is borrowed unchanged. Parsed parameters include
    /// inherited namespace declarations and `xml:space`, so the returned markup
    /// can be passed to [`Self::new`] outside its original signature document.
    /// The base URI the stylesheet inherited from its `<Transform>` is context
    /// of where it is placed, not markup: placed elsewhere, its relative
    /// references resolve against the base of the new place (XML Base
    /// section 4), and its own `xml:base`, kept as written, against that.
    #[must_use]
    pub fn source(&self) -> std::borrow::Cow<'_, str> {
        self.markup()
    }

    /// Markup that parses as the same stylesheet in any `<Transform>`.
    ///
    /// A parsed stylesheet may use namespaces declared on its original ancestors and
    /// entities of its original DTD; its serialization carries them, with references
    /// replaced, so it needs neither. Its inherited base URI is the placement's,
    /// as [`Self::source`] says, so its relative references resolve at the new
    /// placement.
    pub(crate) fn markup(&self) -> std::borrow::Cow<'_, str> {
        match &self.parsed {
            Some(parsed) => parsed.text(XsltStylesheetSemantics::Specification),
            None => std::borrow::Cow::Borrowed(&self.source),
        }
    }

    /// The length of [`Self::markup`], without materializing it.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn markup_len(&self) -> usize {
        match &self.parsed {
            Some(parsed) => parsed.document.len() + parsed.inherited.len(),
            None => self.source.len(),
        }
    }
}

/// Text whose allocation stays within `limit` bytes, refused before it would exceed it.
struct Bounded {
    text: String,
    limit: usize,
}

impl Bounded {
    const fn new(limit: usize) -> Self {
        Self {
            text: String::new(),
            limit,
        }
    }

    /// Append `piece`; a refusal carries the length that would exceed the limit.
    fn push_str(&mut self, piece: &str) -> Result<(), usize> {
        let needed = self.text.len().checked_add(piece.len()).ok_or(usize::MAX)?;
        if needed > self.limit {
            return Err(needed);
        }
        if needed > self.text.capacity() {
            let available = self.limit - self.text.capacity();
            if needed > available {
                return Err(self.text.capacity().saturating_add(needed));
            }
            // A capacity never exceeds `isize::MAX`, so doubling it cannot overflow.
            let grown = (self.text.capacity() * 2).clamp(needed, available);
            self.text
                .try_reserve_exact(grown - self.text.len())
                .map_err(|_| needed)?;
            // An allocator may grant more than requested; what it granted is what is held.
            if self.text.capacity() > self.limit {
                return Err(self.text.capacity());
            }
        }
        self.text.push_str(piece);
        Ok(())
    }
}

/// The same serializer targets either captured native markup or query-owned bytes.
trait Markup {
    fn len(&self) -> usize;
    fn capacity(&self) -> usize;
    fn limit(&mut self) -> &mut usize;
    fn push_str(&mut self, text: &str) -> Result<(), Unavailable>;
    fn remaining(&mut self) -> usize {
        let capacity = self.capacity();
        *self.limit() - capacity
    }
    /// Keep temporary storage beside every old/new output allocation.
    fn with_staging<T>(
        &mut self,
        bytes: usize,
        write: impl FnOnce(&mut Self) -> Result<T, Unavailable>,
    ) -> Result<T, Unavailable>
    where
        Self: Sized,
    {
        let limit = *self.limit();
        if bytes > self.remaining() {
            return Err(Unavailable::Exceeds(self.capacity().saturating_add(bytes)));
        }
        *self.limit() = limit - bytes;
        let result = write(self);
        *self.limit() = limit;
        result.map_err(|error| error.with_held(bytes))
    }
    fn push(&mut self, character: char) -> Result<(), Unavailable> {
        self.push_str(character.encode_utf8(&mut [0; 4]))
    }
}

impl Markup for Bounded {
    fn len(&self) -> usize {
        self.text.len()
    }
    fn capacity(&self) -> usize {
        self.text.capacity()
    }
    fn limit(&mut self) -> &mut usize {
        &mut self.limit
    }
    fn push_str(&mut self, text: &str) -> Result<(), Unavailable> {
        Bounded::push_str(self, text).map_err(Unavailable::Exceeds)
    }
}

struct QueryMarkup<B: crate::c14n::scratch::Bytes> {
    bytes: B,
    limit: usize,
}

impl<B: crate::c14n::scratch::Bytes> QueryMarkup<B> {
    #[expect(
        clippy::expect_used,
        reason = "Markup appends only UTF-8 string fragments"
    )]
    fn text(&self) -> &str {
        // Only UTF-8 string fragments are appended by Markup.
        std::str::from_utf8(&self.bytes).expect("serialized markup is UTF-8")
    }
    fn append(&mut self, text: &[u8]) -> Result<(), Unavailable> {
        let needed = self.bytes.len().checked_add(text.len()).ok_or(usize::MAX)?;
        if needed > self.limit {
            return Err(Unavailable::Exceeds(needed));
        }
        if needed > self.bytes.capacity() {
            let old = self.bytes.capacity();
            let available = self.limit - old;
            if needed > available {
                return Err(Unavailable::Exceeds(old.saturating_add(needed)));
            }
            // Vec's native minimum growth is eight bytes; the accounted storage
            // reserves exactly this target, before calling its allocator.
            let target = (old * 2).max(needed).max(8);
            if target > available {
                return Err(Unavailable::Exceeds(old.saturating_add(target)));
            }
            self.bytes
                .reserve(target - self.bytes.len())
                .map_err(TransformError::from)?;
            if self.bytes.capacity() > available {
                return Err(Unavailable::Exceeds(
                    old.saturating_add(self.bytes.capacity()),
                ));
            }
        }
        self.bytes.append(text).map_err(TransformError::from)?;
        Ok(())
    }
}

impl<B: crate::c14n::scratch::Bytes> Markup for QueryMarkup<B> {
    fn len(&self) -> usize {
        self.bytes.len()
    }
    fn capacity(&self) -> usize {
        self.bytes.capacity()
    }
    fn limit(&mut self) -> &mut usize {
        &mut self.limit
    }
    fn push_str(&mut self, text: &str) -> Result<(), Unavailable> {
        self.append(text.as_bytes())
    }
}

enum QueryStylesheet<'a, B: crate::c14n::scratch::Bytes> {
    Borrowed(&'a str),
    Owned(QueryMarkup<B>),
}

impl<B: crate::c14n::scratch::Bytes> QueryStylesheet<'_, B> {
    fn len(&self) -> usize {
        match self {
            Self::Borrowed(text) => text.len(),
            Self::Owned(text) => text.len(),
        }
    }
    fn text(&self) -> &str {
        match self {
            Self::Borrowed(text) => text,
            Self::Owned(text) => text.text(),
        }
    }
    fn capacity(&self) -> usize {
        match self {
            Self::Borrowed(_) => 0,
            Self::Owned(text) => text.bytes.capacity(),
        }
    }
}

enum DecodeFailure {
    Encoding(crate::encoding::XmlEncodingError),
    Refused(TransformError),
}

impl From<crate::encoding::XmlEncodingError> for DecodeFailure {
    fn from(error: crate::encoding::XmlEncodingError) -> Self {
        Self::Encoding(error)
    }
}

/// The existing decoder grammar, with the same query storage and a bounded
/// growth peak. Native and accounted execution use one allocation strategy.
struct WorkspaceDecoder<'s, S> {
    scratch: &'s S,
    limit: usize,
    held: usize,
}

impl<S: TransformScratch> WorkspaceDecoder<'_, S> {
    fn refused(&self, error: Unavailable) -> DecodeFailure {
        DecodeFailure::Refused(match error {
            Unavailable::Exceeds(actual) => PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORKSPACE_BYTES,
                maximum: self.limit + self.held,
                actual: self.held.saturating_add(actual),
            }
            .into(),
            Unavailable::Refused(error) => error,
            Unavailable::Missing => unreachable!("decoding has no stylesheet lookup"),
        })
    }
}

impl<S: TransformScratch> crate::xml_input_shared::DecodeStorage for WorkspaceDecoder<'_, S> {
    type Text = <S::Decoder as crate::xml_input_shared::DecodeStorage>::Text;
    type Buffer = QueryMarkup<S::Bytes>;
    type Error = DecodeFailure;
    fn label_error(&self, kind: crate::xml_input_shared::LabelError, label: &str) -> DecodeFailure {
        DecodeFailure::Refused(S::decode_error(
            self.scratch.decoder().label_error(kind, label),
        ))
    }
    fn charge(&self, bytes: usize) -> Result<(), DecodeFailure> {
        self.scratch
            .charge(bytes)
            .map_err(|error| DecodeFailure::Refused(error.into()))
    }
    fn buffer(&self) -> Self::Buffer {
        QueryMarkup {
            bytes: self.scratch.bytes(),
            limit: self.limit,
        }
    }
    fn len(&self, buffer: &Self::Buffer) -> usize {
        buffer.len()
    }
    fn append(&self, buffer: &mut Self::Buffer, text: &str) -> Result<(), DecodeFailure> {
        buffer.push_str(text).map_err(|error| self.refused(error))
    }
    fn finish(&self, buffer: Self::Buffer) -> Result<Self::Text, DecodeFailure> {
        S::decoded_text(buffer.bytes).map_err(DecodeFailure::Refused)
    }
    fn replace(
        &self,
        text: Self::Text,
        range: std::ops::Range<usize>,
        replacement: &str,
    ) -> Result<Self::Text, DecodeFailure> {
        let mut buffer = self.buffer();
        let held = S::decoded_capacity(&text);
        buffer.limit = self
            .limit
            .checked_sub(held)
            .ok_or_else(|| self.refused(Unavailable::Exceeds(held)))?;
        for part in [
            &text.as_ref()[..range.start],
            replacement,
            &text.as_ref()[range.end..],
        ] {
            buffer.push_str(part).map_err(|error| {
                self.refused(match error {
                    Unavailable::Exceeds(actual) => {
                        Unavailable::Exceeds(held.saturating_add(actual))
                    }
                    error => error,
                })
            })?;
        }
        self.finish(buffer)
    }
}

/// Whether `element` is an `xsl:stylesheet` or `xsl:transform` element.
///
/// `XMLDSig` 1.1 section 6.6.5 requires "the mandatory XSLT namespace-qualified
/// stylesheet element" as the parameter, so a literal result element used as a
/// simplified stylesheet (XSLT 1.0 section 2.3) is not accepted.
/// <https://www.w3.org/TR/xmldsig-core1/#sec-XSLT>
pub(super) fn is_stylesheet_element(element: crate::xml::dom::Node<'_, '_>) -> bool {
    let name = element.tag_name();
    super::is_xslt_stylesheet_name(name.namespace(), name.name())
}

/// Append `value`, writing each byte `escape` maps as its reference and the runs
/// between them as they are.
fn push_escaped(
    out: &mut impl Markup,
    value: &str,
    escape: impl Fn(u8) -> Option<&'static str>,
) -> Result<(), Unavailable> {
    let mut run = 0;
    for (index, byte) in value.bytes().enumerate() {
        // Every escaped character is ASCII, so `index` is a character boundary.
        if let Some(reference) = escape(byte) {
            out.push_str(&value[run..index])?;
            out.push_str(reference)?;
            run = index + 1;
        }
    }
    out.push_str(&value[run..])
}

/// Append `value` as the content of a double-quoted attribute.
fn push_attribute_value(out: &mut impl Markup, value: &str) -> Result<(), Unavailable> {
    push_escaped(out, value, |byte| match byte {
        b'&' => Some("&amp;"),
        b'<' => Some("&lt;"),
        b'"' => Some("&quot;"),
        // Attribute-value normalization would turn these into spaces.
        b'\t' => Some("&#9;"),
        b'\n' => Some("&#10;"),
        b'\r' => Some("&#13;"),
        _ => None,
    })
}

/// Append `value` as character data.
fn push_text(out: &mut impl Markup, value: &str) -> Result<(), Unavailable> {
    push_escaped(out, value, |byte| match byte {
        b'&' => Some("&amp;"),
        b'<' => Some("&lt;"),
        b'>' => Some("&gt;"),
        // Line-end normalization would turn a literal carriage return into a line feed.
        b'\r' => Some("&#13;"),
        _ => None,
    })
}

/// Append `prefix:local`, or `local` without a prefix.
fn push_name(out: &mut impl Markup, prefix: Option<&str>, local: &str) -> Result<(), Unavailable> {
    if let Some(prefix) = prefix {
        out.push_str(prefix)?;
        out.push(':')?;
    }
    out.push_str(local)
}

/// Append ` prefix:local="value"`.
fn push_attribute(
    out: &mut impl Markup,
    prefix: Option<&str>,
    local: &str,
    value: &str,
) -> Result<(), Unavailable> {
    out.push(' ')?;
    push_name(out, prefix, local)?;
    out.push_str("=\"")?;
    push_attribute_value(out, value)?;
    out.push('"')
}

/// Append ` xmlns[:prefix]="uri"`.
fn push_declaration(
    out: &mut impl Markup,
    prefix: Option<&str>,
    uri: &str,
) -> Result<(), Unavailable> {
    match prefix {
        Some(prefix) => push_attribute(out, Some("xmlns"), prefix, uri),
        None => push_attribute(out, None, "xmlns", uri),
    }
}

/// The `xml:space` value `element` carries itself.
fn own_xml_space<'a>(element: crate::xml::dom::Node<'a, 'a>) -> Option<&'a str> {
    const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
    element
        .attributes()
        .find(|attribute| attribute.namespace() == Some(XML_NS) && attribute.name() == "space")
        .map(crate::xml::dom::Attribute::value)
}

/// Prefixes declared on `element` itself, `None` for the default namespace; `work`
/// pays for each step before it runs.
///
/// The tree keeps only in-scope bindings. The declarations written in the
/// element's start tag are read from it, including those that repeat a binding
/// of the parent; bindings that differ from the parent's are added, which covers
/// declarations an internal DTD defaults (XML 1.0 section 3.3.2) and elements
/// produced by entity replacement, which have no start tag of their own.
fn declared_prefixes<'a, W: FnMut(usize) -> Result<(), TransformError>, S: TransformScratch>(
    element: crate::xml::dom::Node<'a, 'a>,
    work: &mut W,
    scratch: &S,
    limit: usize,
) -> Result<S::Values<Option<&'a str>>, Unavailable> {
    let range = element.range();
    // XML 1.0 sections 3.1 and 4.4.2: an included entity's children can
    // originate in the DTD, so their source ranges cannot delimit this tag.
    // https://www.w3.org/TR/2008/REC-xml-20081126/#sec-starttags
    let source = element
        .document()
        .input_text()
        .get(range.clone())
        .filter(|markup| markup.starts_with('<'))
        .unwrap_or("");
    let mut quote = None;
    let mut end = 0;
    for (index, byte) in source.bytes().enumerate() {
        work(1)?;
        match (quote, byte) {
            (Some(delimiter), byte) if delimiter == byte => quote = None,
            (None, b'\'' | b'"') => quote = Some(byte),
            (None, b'>') => {
                end = index + 1;
                break;
            }
            _ => {}
        }
    }
    let markup = &source[..end];
    let scope = element.namespaces().len();
    work(markup.len())?;
    let mut declared = scratch.values();
    // The DOM has already validated the tag. Inspect namespace metadata with
    // the scanner's allocation-free tokenizer, rather than rebuilding and
    // sorting all ordinary attributes merely to discard them.
    let mut tokens = xmlparser::Tokenizer::from(markup);
    let mut complete = false;
    if matches!(
        tokens.next(),
        Some(Ok(xmlparser::Token::ElementStart { .. }))
    ) {
        for token in tokens {
            match token {
                Ok(xmlparser::Token::Attribute { prefix, local, .. }) => {
                    work(scope + 1)?;
                    let declaration = if prefix.is_empty() && local.as_str() == "xmlns" {
                        Some(None)
                    } else if prefix.as_str() == "xmlns" {
                        element
                            .namespaces()
                            .find(|namespace| namespace.name() == Some(local.as_str()))
                            .map(crate::xml::dom::Namespace::name)
                    } else {
                        None
                    };
                    if let Some(prefix) = declaration {
                        push_declared_prefix(&mut declared, prefix, limit)?;
                    }
                }
                Ok(xmlparser::Token::ElementEnd { .. }) => {
                    complete = true;
                    break;
                }
                _ => break,
            }
        }
    }
    if !complete {
        // Entity-origin ranges may not describe this element's own start tag.
        // In that case only the authoritative tree's changed bindings apply.
        declared = scratch.values();
    }
    let parent = element.parent();
    let parent_scope = parent.map_or(0, |parent| parent.namespaces().len());
    let inherited =
        |prefix: Option<&str>| parent.and_then(|parent| parent.lookup_namespace_uri(prefix));
    for namespace in element.namespaces() {
        work(parent_scope + declared.len() + 1)?;
        let prefix = namespace.name();
        if inherited(prefix) != Some(namespace.uri()) && !declared.contains(&prefix) {
            push_declared_prefix(&mut declared, prefix, limit)?;
        }
    }
    work(scope + parent_scope + declared.len() + 1)?;
    if element.lookup_namespace_uri(None).is_none()
        && inherited(None).is_some()
        && !declared.contains(&None)
    {
        push_declared_prefix(&mut declared, None, limit)?;
    }
    Ok(declared)
}

/// Grow the only retained start-tag metadata, admitting both blocks before reserve.
fn push_declared_prefix<'a>(
    declared: &mut impl crate::c14n::scratch::List<Option<&'a str>>,
    prefix: Option<&'a str>,
    limit: usize,
) -> Result<(), Unavailable> {
    if declared.len() == declared.capacity() {
        let unit = std::mem::size_of::<Option<&str>>();
        let old = declared.capacity() * unit;
        let target = declared.capacity().checked_mul(2).ok_or(usize::MAX)?.max(4);
        let new = target.checked_mul(unit).ok_or(usize::MAX)?;
        let peak = old.checked_add(new).ok_or(usize::MAX)?;
        if peak > limit {
            return Err(Unavailable::Exceeds(peak));
        }
        declared
            .reserve_exact(target - declared.len())
            .map_err(TransformError::from)?;
        let actual = old.saturating_add(declared.capacity() * unit);
        if actual > limit {
            return Err(Unavailable::Exceeds(actual));
        }
    }
    declared.push(prefix).map_err(TransformError::from)?;
    Ok(())
}

/// What a serialized stylesheet does with what its element inherits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Inheritance {
    /// Written on the stylesheet element: the text compiled under the specification.
    Inline,
    /// Kept apart, for either semantics to use later.
    Separate,
    /// Neither written nor kept: the text compiled under libxmlsec1 semantics.
    Omit,
}

impl ParsedStylesheet {
    /// Serialize the stylesheet element of `transform` from the parsed tree, refusing
    /// before the text would take more than `limit` bytes; `work` pays for each step
    /// before it runs. The inherited `xml:base` values are kept with what
    /// `inheritance` keeps when `bases` asks for them: only the specification
    /// semantics compile under them.
    fn from_transform<W: FnMut(usize) -> Result<(), TransformError>>(
        transform: crate::xml::dom::Node<'_, '_>,
        limit: usize,
        (inheritance, bases): (Inheritance, bool),
        work: &mut W,
    ) -> Result<Self, Unavailable> {
        let root = transform
            .children()
            .find(crate::xml::dom::Node::is_element)
            .ok_or(Unavailable::Missing)?;
        let mut inherited = Bounded::new(limit);
        if inheritance != Inheritance::Omit {
            serialize_inherited(
                transform,
                root,
                &mut inherited,
                work,
                &crate::c14n::scratch::Native,
            )?;
        }
        // `Bounded` keeps its capacity within its limit.
        let mut document = Bounded::new(limit - inherited.text.capacity());
        let inline = (inheritance == Inheritance::Inline).then_some(inherited.text.as_str());
        let at = serialize_stylesheet_children(
            transform,
            root,
            &mut document,
            inline,
            work,
            &crate::c14n::scratch::Native,
        )
        .map_err(|error| error.with_held(inherited.text.capacity()))?;
        let held = inherited.text.capacity() + document.text.capacity();
        let (bases, uncopied_base) = if inheritance == Inheritance::Omit {
            (Vec::new(), false)
        } else if bases {
            let bases = inherited_bases(transform, limit - held, work)
                .map_err(|error| error.with_held(held))?;
            (bases, false)
        } else {
            (Vec::new(), has_inherited_base(transform, work)?)
        };
        Ok(Self {
            document: document.text,
            inherited: inherited.text,
            at,
            bases,
            uncopied_base,
        })
    }
}

/// Whether `transform` or an ancestor has an `xml:base`; `work` pays for
/// each element before it is read, as [`inherited_bases`] does.
fn has_inherited_base<W: FnMut(usize) -> Result<(), TransformError>>(
    transform: crate::xml::dom::Node<'_, '_>,
    work: &mut W,
) -> Result<bool, Unavailable> {
    let mut node = Some(transform);
    while let Some(element) = node {
        work(element.attributes().len() + 1)?;
        if crate::c14n::xml_base::own_xml_base(element).is_some() {
            return Ok(true);
        }
        node = element.parent().filter(crate::xml::dom::Node::is_element);
    }
    Ok(false)
}

/// The `xml:base` values of `transform` and its ancestors, outermost first,
/// copied as written within `limit` bytes; `work` pays for each element
/// before it is read.
fn inherited_bases<W: FnMut(usize) -> Result<(), TransformError>>(
    transform: crate::xml::dom::Node<'_, '_>,
    limit: usize,
    work: &mut W,
) -> Result<Vec<String>, Unavailable> {
    let mut bases = Vec::new();
    let mut held = 0usize;
    let mut node = Some(transform);
    while let Some(element) = node {
        work(element.attributes().len() + 1)?;
        if let Some(base) = crate::c14n::xml_base::own_xml_base(element) {
            let slot = std::mem::size_of::<String>();
            held = held
                .checked_add(base.len())
                .and_then(|held| held.checked_add(slot))
                .ok_or(usize::MAX)?;
            if held > limit {
                return Err(Unavailable::Exceeds(held));
            }
            // Growing the list moves its slots: the old allocation lives
            // beside the new one until the move ends, so both fit the limit.
            if bases.len() == bases.capacity() {
                let peak = bases
                    .capacity()
                    .checked_mul(slot)
                    .and_then(|old| held.checked_add(old))
                    .ok_or(usize::MAX)?;
                if peak > limit {
                    return Err(Unavailable::Exceeds(peak));
                }
            }
            // The copy is work of the serialization, as the markup it writes is.
            work(base.len())?;
            let refused =
                |_| TransformError::from(structured_asn1::memory::MemoryError::LimitExceeded);
            bases.try_reserve_exact(1).map_err(refused)?;
            let mut value = String::new();
            value.try_reserve_exact(base.len()).map_err(refused)?;
            value.push_str(base);
            bases.push(value);
        }
        node = element.parent().filter(crate::xml::dom::Node::is_element);
    }
    bases.reverse();
    Ok(bases)
}

fn serialize_inherited<W: FnMut(usize) -> Result<(), TransformError>, S: TransformScratch>(
    transform: crate::xml::dom::Node<'_, '_>,
    root: crate::xml::dom::Node<'_, '_>,
    out: &mut impl Markup,
    work: &mut W,
    scratch: &S,
) -> Result<(), Unavailable> {
    let held = out.capacity();
    let root_declarations = declared_prefixes(root, work, scratch, out.remaining())
        .map_err(|error| error.with_held(held))?;
    let staged = root_declarations.capacity() * std::mem::size_of::<Option<&str>>();
    out.with_staging(staged, |out| {
        for namespace in transform.namespaces() {
            work(root_declarations.len() + namespace.uri().len() + 1)?;
            let prefix = namespace.name();
            if prefix != Some("xml") && !root_declarations.contains(&prefix) {
                push_declaration(out, prefix, namespace.uri())?;
            }
        }
        Ok(())
    })?;
    drop(root_declarations);
    // XSLT 1.0 section 3.4: the nearest inherited xml:space applies to
    // stylesheet text, not to source-document stripping.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#strip
    let mut space = None;
    let mut ancestor = Some(root);
    while space.is_none()
        && let Some(node) = ancestor
    {
        work(node.attributes().len() + 1)?;
        space = node
            .is_element()
            .then(|| own_xml_space(node))
            .flatten()
            .map(|value| (node == root, value));
        ancestor = node.parent();
    }
    if space == Some((false, "preserve")) {
        push_attribute(out, Some("xml"), "space", "preserve")?;
    }
    Ok(())
}

impl<'a> XsltParameter<'a> {
    /// Serialize directly into current-query storage before the native engine
    /// lease is admitted. No intermediate native document or ownership copy.
    fn document_in<S: TransformScratch>(
        self,
        semantics: XsltStylesheetSemantics,
        limit: usize,
        scratch: &S,
        work: &mut impl FnMut(usize) -> Result<(), TransformError>,
    ) -> Result<QueryStylesheet<'a, S::Bytes>, Unavailable> {
        let mut out = QueryMarkup {
            bytes: scratch.bytes(),
            limit,
        };
        match self {
            Self::Stylesheet(stylesheet) => match &stylesheet.parsed {
                Some(parsed)
                    if semantics == XsltStylesheetSemantics::Specification
                        && !parsed.inherited.is_empty() =>
                {
                    let size = parsed
                        .document
                        .len()
                        .checked_add(parsed.inherited.len())
                        .ok_or(usize::MAX)?;
                    if size > limit {
                        return Err(Unavailable::Exceeds(size));
                    }
                    work(size)?;
                    // All three fragments are known: reserve the final shape once.
                    out.bytes.reserve(size).map_err(TransformError::from)?;
                    if out.bytes.capacity() > limit {
                        return Err(Unavailable::Exceeds(out.bytes.capacity()));
                    }
                    let (head, tail) = parsed.document.split_at(parsed.at);
                    for part in [head, &parsed.inherited, tail] {
                        out.push_str(part)?;
                    }
                }
                Some(parsed) => return Ok(QueryStylesheet::Borrowed(&parsed.document)),
                None => return Ok(QueryStylesheet::Borrowed(&stylesheet.source)),
            },
            Self::Transform(transform) => {
                let root = transform
                    .children()
                    .find(crate::xml::dom::Node::is_element)
                    .ok_or(Unavailable::Missing)?;
                let mut inherited = QueryMarkup {
                    bytes: scratch.bytes(),
                    limit,
                };
                if semantics == XsltStylesheetSemantics::Specification {
                    serialize_inherited(transform, root, &mut inherited, work, scratch)?;
                }
                out.limit -= inherited.bytes.capacity();
                work(inherited.len())?;
                serialize_stylesheet_children(
                    transform,
                    root,
                    &mut out,
                    Some(inherited.text()),
                    work,
                    scratch,
                )
                .map_err(|error| error.with_held(inherited.bytes.capacity()))?;
            }
        }
        Ok(QueryStylesheet::Owned(out))
    }
}

fn serialize_stylesheet_children<
    W: FnMut(usize) -> Result<(), TransformError>,
    S: TransformScratch,
>(
    transform: crate::xml::dom::Node<'_, '_>,
    root: crate::xml::dom::Node<'_, '_>,
    out: &mut impl Markup,
    inherited: Option<&str>,
    work: &mut W,
    scratch: &S,
) -> Result<usize, Unavailable> {
    // XSLT 1.0 section 12.1: document('') exposes the stylesheet document,
    // including comments and processing instructions beside its root element.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#document
    let mut at = 0;
    for child in transform.children() {
        if child.is_text() {
            let text = child.text().unwrap_or("");
            work(text.len() + 1)?;
            // XPath 1.0 section 5.1 excludes text children of the root node.
            // XML 1.0 section 2.8 permits literal Misc whitespace here, not
            // character references such as the escaped carriage return.
            // https://www.w3.org/TR/1999/REC-xpath-19991116/#root-node
            // https://www.w3.org/TR/2008/REC-xml-20081126/#sec-prolog-dtd
            if super::super::whitespace::is_xml_whitespace_only(text) {
                continue;
            }
        }
        let offset = serialize_element(
            child,
            out,
            if child == root { inherited } else { None },
            work,
            scratch,
        )?;
        if child == root {
            at = offset;
        }
    }
    Ok(at)
}

/// Write `root` and its content to `out`; returns the offset just after its name,
/// where `inherited` is written when given.
///
/// The walk follows sibling and parent links, so neither native recursion nor a
/// stack grows with the stylesheet. `work` pays for each node before it is written:
/// its names and values, and the namespace lookups of its declarations.
#[expect(
    clippy::expect_used,
    reason = "the walk climbs only from nodes below `root`, each of which has a parent"
)]
fn serialize_element<W: FnMut(usize) -> Result<(), TransformError>, S: TransformScratch>(
    root: crate::xml::dom::Node<'_, '_>,
    out: &mut impl Markup,
    inherited: Option<&str>,
    work: &mut W,
    scratch: &S,
) -> Result<usize, Unavailable> {
    let mut at = 0;
    let mut node = root;
    loop {
        let mut descended = false;
        if node.is_element() {
            let name = node.prefix().map_or(0, str::len) + node.tag_name().name().len();
            // Opened and closed, with the markup around both.
            work(2 * name + 5)?;
            out.push('<')?;
            push_name(out, node.prefix(), node.tag_name().name())?;
            if node == root {
                at = out.len();
                if let Some(inherited) = inherited {
                    out.push_str(inherited)?;
                }
            }
            let scope = node.namespaces().len();
            let held = out.capacity();
            let declarations = declared_prefixes(node, work, scratch, out.remaining())
                .map_err(|error| error.with_held(held))?;
            let staged = declarations.capacity() * std::mem::size_of::<Option<&str>>();
            out.with_staging(staged, |out| {
                for prefix in declarations.iter().copied() {
                    work(scope + 1)?;
                    push_declaration(out, prefix, node.lookup_namespace_uri(prefix).unwrap_or(""))?;
                }
                Ok(())
            })?;
            drop(declarations);
            for attribute in node.attributes() {
                work(
                    attribute.prefix().map_or(0, str::len)
                        + attribute.name().len()
                        + attribute.value().len()
                        + 4,
                )?;
                push_attribute(out, attribute.prefix(), attribute.name(), attribute.value())?;
            }
            if let Some(child) = node.first_child() {
                out.push('>')?;
                node = child;
                descended = true;
            } else {
                out.push_str("/>")?;
            }
        } else if node.is_comment() {
            work(node.text().map_or(0, str::len) + 7)?;
            out.push_str("<!--")?;
            out.push_str(node.text().unwrap_or(""))?;
            out.push_str("-->")?;
        } else if node.is_pi() {
            if let Some(pi) = node.pi() {
                work(pi.target.len() + pi.value.map_or(0, str::len) + 5)?;
                out.push_str("<?")?;
                out.push_str(pi.target)?;
                if let Some(value) = pi.value {
                    out.push(' ')?;
                    out.push_str(value)?;
                }
                out.push_str("?>")?;
            }
        } else {
            work(node.text().map_or(0, str::len) + 1)?;
            push_text(out, node.text().unwrap_or(""))?;
        }
        if descended {
            continue;
        }
        // Move to the next node, closing every element whose content is complete.
        loop {
            if node == root {
                return Ok(at);
            }
            if let Some(next) = node.next_sibling() {
                node = next;
                break;
            }
            node = node
                .parent()
                .expect("a node below the stylesheet has a parent");
            out.push_str("</")?;
            push_name(out, node.prefix(), node.tag_name().name())?;
            out.push('>')?;
        }
    }
}

/// One XSLT allowance shared by every execution in an operation.
pub(crate) struct Allowance {
    work_used: [Cell<usize>; WORK_KINDS.len()],
    serialization_used: Cell<usize>,
    output_used: Cell<usize>,
    max_work: usize,
    max_output: usize,
    max_workspace: usize,
    max_recursion: usize,
    max_document_bytes: usize,
    max_nodes: usize,
    max_depth: usize,
}

impl Default for Allowance {
    fn default() -> Self {
        Self::new(&ResourcePolicy::default())
    }
}

impl Allowance {
    pub(crate) fn new(resources: &ResourcePolicy) -> Self {
        Self {
            work_used: Default::default(),
            serialization_used: Cell::new(0),
            output_used: Cell::new(0),
            max_work: resources.max_xslt_work,
            max_output: resources.max_xslt_output_bytes,
            max_workspace: resources.max_xslt_workspace_bytes,
            max_recursion: resources.max_xslt_recursion_depth,
            max_document_bytes: resources.max_xml_document_bytes,
            max_nodes: resources.max_xml_nodes,
            max_depth: resources.max_xml_depth,
        }
    }

    /// Starts this allowance from what an earlier part of the operation
    /// spent, kind by kind, so each kind keeps its own total across parts.
    pub(crate) fn resume(&self, spent: &super::XsltUsage) -> Result<(), TransformError> {
        let refuse = |resource, maximum, actual| -> TransformError {
            PolicyViolation::ResourceLimit {
                resource,
                maximum,
                actual,
            }
            .into()
        };
        let work = spent.work();
        if work > self.max_work {
            return Err(refuse(resource_name::XSLT_WORK, self.max_work, work));
        }
        if spent.output > self.max_output {
            return Err(refuse(
                resource_name::XSLT_OUTPUT_BYTES,
                self.max_output,
                spent.output,
            ));
        }
        let (kinds, serialization) = spent.work.split_at(WORK_KINDS.len());
        for (used, amount) in self.work_used.iter().zip(kinds) {
            used.set(*amount);
        }
        self.serialization_used.set(serialization[0]);
        self.output_used.set(spent.output);
        Ok(())
    }

    /// What this allowance has spent, kind by kind.
    pub(crate) fn spent(&self) -> super::XsltUsage {
        let mut usage = super::XsltUsage::default();
        let (kinds, serialization) = usage.work.split_at_mut(WORK_KINDS.len());
        for (amount, used) in kinds.iter_mut().zip(&self.work_used) {
            *amount = used.get();
        }
        serialization[0] = self.serialization_used.get();
        usage.output = self.output_used.get();
        usage
    }

    fn workspace_error(&self, actual: usize) -> TransformError {
        PolicyViolation::ResourceLimit {
            resource: resource_name::XSLT_WORKSPACE_BYTES,
            maximum: self.max_workspace,
            actual,
        }
        .into()
    }

    fn serialize(&self, units: usize) -> Result<(), TransformError> {
        let used = self.serialization_used.get();
        if units > self.max_work - used {
            return Err(PolicyViolation::ResourceLimit {
                resource: resource_name::XSLT_WORK,
                maximum: self.max_work,
                actual: used.saturating_add(units),
            }
            .into());
        }
        self.serialization_used.set(used + units);
        Ok(())
    }

    fn work_used(&self, kind: BudgetKind) -> usize {
        WORK_KINDS
            .iter()
            .position(|candidate| *candidate == kind)
            .map_or(0, |index| self.work_used[index].get())
    }

    fn execution_budget(&self, workspace: usize, external_documents: usize) -> ExecutionBudget {
        // Each admitted amount was at most the remainder offered, so `used <= max` holds.
        let remaining = |kind| self.max_work - self.work_used(kind);
        ExecutionBudget {
            source_bytes: self.max_document_bytes,
            external_documents,
            recursion_depth: self.max_recursion,
            xpath_evaluations: remaining(BudgetKind::XPathEvaluations),
            xpath_operations: remaining(BudgetKind::XPathOperations),
            extension_operations: remaining(BudgetKind::ExtensionOperations),
            pattern_evaluations: remaining(BudgetKind::PatternEvaluations),
            template_applications: remaining(BudgetKind::TemplateApplications),
            sort_comparisons: remaining(BudgetKind::SortComparisons),
            key_entries: remaining(BudgetKind::KeyEntries),
            result_nodes: remaining(BudgetKind::ResultNodes),
            serialized_bytes: self.max_output - self.output_used.get(),
            messages: remaining(BudgetKind::Messages),
            owned_bytes: workspace,
        }
    }

    fn admit(&self, usage: &ExecutionUsage) {
        for (index, kind) in WORK_KINDS.into_iter().enumerate() {
            let used = &self.work_used[index];
            used.set(used.get() + admitted(usage, kind));
        }
        self.output_used
            .set(self.output_used.get() + usage.serialized_bytes);
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Stylesheet,
    Input,
    Execution,
}

fn uri_refusal() -> TransformError {
    // XMLDSig gives the transform no base URI or resolver; libxmlsec1 forbids
    // file and network access through xsltSetSecurityPrefs as well.
    PolicyViolation::Uri {
        operation: "XSLT transform",
        reason: "stylesheets cannot resolve external resources",
    }
    .into()
}

fn map_error<S: TransformScratch>(
    error: Error,
    phase: Phase,
    held: usize,
    allowance: &Allowance,
    workspace: usize,
    scratch: &S,
) -> TransformError {
    let limit = |resource, maximum, actual| -> TransformError {
        PolicyViolation::ResourceLimit {
            resource,
            maximum,
            actual,
        }
        .into()
    };
    match error {
        Error::Budget { kind, actual, .. } => match kind {
            BudgetKind::OwnedBytes | BudgetKind::NamespaceScopeBytes
                if workspace < allowance.max_workspace =>
            {
                // The operation's memory account, not the policy, granted less.
                structured_asn1::memory::MemoryError::LimitExceeded.into()
            }
            BudgetKind::OwnedBytes | BudgetKind::NamespaceScopeBytes => limit(
                resource_name::XSLT_WORKSPACE_BYTES,
                allowance.max_workspace,
                // The engine reports `usize::MAX` for a total it cannot represent;
                // adding what earlier stages hold keeps that meaning.
                held.saturating_add(actual),
            ),
            BudgetKind::StylesheetBytes | BudgetKind::SourceBytes => limit(
                resource_name::XML_DOCUMENT,
                allowance.max_document_bytes,
                actual,
            ),
            BudgetKind::SourceNodes => limit(resource_name::XML_NODES, allowance.max_nodes, actual),
            BudgetKind::RecursionDepth => match phase {
                Phase::Input => limit(resource_name::XML_DEPTH, allowance.max_depth, actual),
                Phase::Stylesheet | Phase::Execution => limit(
                    resource_name::XSLT_RECURSION_DEPTH,
                    allowance.max_recursion,
                    actual,
                ),
            },
            BudgetKind::SerializedBytes => limit(
                resource_name::XSLT_OUTPUT_BYTES,
                allowance.max_output,
                allowance.output_used.get() + actual,
            ),
            BudgetKind::ImportedModules | BudgetKind::ExternalDocuments => uri_refusal(),
            kind if WORK_KINDS.contains(&kind) => limit(
                resource_name::XSLT_WORK,
                allowance.max_work,
                allowance.work_used(kind) + actual,
            ),
            _ => scratch.xslt_error(&Error::Budget {
                kind,
                limit: 0,
                actual,
            }),
        },
        // A module the caller's source does not have; a `document()` of one
        // selects nothing instead.
        Error::ResourceNotFound { uri } => TransformError::ExternalResourceUnavailable(uri),
        // A refusal of a granted read is reported by the grant it refused.
        Error::StaleResource { .. }
        | Error::Resolver { .. }
        | Error::ResourceAccessDenied { .. } => uri_refusal(),
        error => scratch.xslt_error(&error),
    }
}

/// Refuse a document type declaration before the engine applies it.
///
/// The engine expands internal entities and applies attribute defaults, which
/// changes the signed data, so this follows the operation's XML input policy. The
/// query pays for the scan before it runs.
fn reject_document_type<S: TransformScratch>(
    xml: &str,
    settings: DocumentParseSettings,
    scratch: &S,
) -> Result<(), TransformError> {
    if settings.allow_dtd {
        return Ok(());
    }
    scratch.charge(xml.len())?;
    if declares_document_type(xml) {
        return Err(super::map_transform_xml_parse_error(
            XmlDocumentError::Parse(crate::xml::dom::ParseError::DtdDetected),
            settings,
        ));
    }
    Ok(())
}

/// Whether `xml` declares a document type before its root element. A
/// lexical error is reported by the engine's own parse of the same text.
fn declares_document_type(xml: &str) -> bool {
    let mut scanner = crate::xml_input_shared::lexical::Scanner::new(xml);
    while let Ok(Some(event)) = scanner.next_event() {
        match event {
            crate::xml_input_shared::lexical::Event::DocType { .. } => return true,
            crate::xml_input_shared::lexical::Event::Start(_)
            | crate::xml_input_shared::lexical::Event::Empty(_) => return false,
            _ => {}
        }
    }
    false
}

/// The parser work an engine pass may do: what both the operation and the query admit.
fn parse_work_limit<S: TransformScratch>(xml_parse: &XmlParseWorkBudget, scratch: &S) -> usize {
    xml_parse.remaining().min(scratch.work_remaining())
}

/// The `xml:base` resolution an engine pass may do: what the operation's XML Base
/// budget admits, its bytes within the query's work too, as resolving them is work of
/// the query like canonicalization's `xml:base` fixup.
fn xml_base_limit<S: TransformScratch>(
    xml_base: &XmlBaseResolutionBudget,
    scratch: &S,
) -> crate::xslt::XmlBaseBudget {
    let mut limit = xml_base.remaining();
    limit.bytes = limit.bytes.min(scratch.work_remaining());
    limit
}

/// Debit the parser work an engine pass admitted from the operation and the query, and
/// its `xml:base` resolution from the operation's XML Base budget and the query; a pass
/// refused at the offered limit is refused by whichever limit set it, with that limit's
/// own refusal.
fn charge_parse_work<T, S: TransformScratch>(
    reported: Reported<T, ParseUsage>,
    (xml_parse, xml_base): (&XmlParseWorkBudget, &XmlBaseResolutionBudget),
    scratch: &S,
) -> Result<Result<T, Error>, TransformError> {
    // The engine was offered the smaller remainder, so what it admitted fits both.
    let used = reported.usage.parse_work_bytes;
    debit_parse_work(used, xml_parse, scratch)?;
    // The engine was offered what remains of the bytes, so what it used fits.
    let resolved = reported.usage.xml_base_bytes;
    let xml_base_error = super::super::uri::map_xml_base_resolution_error;
    xml_base.charge_bytes(resolved).map_err(xml_base_error)?;
    scratch.charge(resolved)?;
    match reported.outcome {
        // The operation's own XML Base refusals, as its other resolutions report them.
        Err(Error::Budget {
            kind: BudgetKind::XmlBaseComponents,
            actual,
            ..
        }) => Err(xml_base
            .check_components(actual)
            .map_err(xml_base_error)
            .err()
            .unwrap_or_else(|| TransformError::Xslt("xml:base components exceeded".into()))),
        Err(Error::Budget {
            kind: BudgetKind::XmlBaseBytes,
            actual,
            ..
        }) => {
            let excess = actual - resolved;
            let refused = if excess > xml_base.remaining().bytes {
                xml_base.charge_bytes(excess).map_err(xml_base_error).err()
            } else {
                scratch.charge(excess).err().map(TransformError::from)
            };
            Err(refused
                .unwrap_or_else(|| TransformError::Xslt("xml:base resolution exceeded".into())))
        }
        Err(Error::Budget {
            kind: BudgetKind::ParseWorkBytes,
            actual,
            ..
        }) => {
            let excess = actual - used;
            let refused = if excess > xml_parse.remaining() {
                xml_parse
                    .charge_policy(excess)
                    .err()
                    .map(TransformError::from)
            } else {
                scratch.charge(excess).err().map(TransformError::from)
            };
            Err(refused.unwrap_or_else(|| {
                TransformError::Xslt("XSLT parser work exceeded its allowance".into())
            }))
        }
        outcome => Ok(outcome),
    }
}

/// [`charge_parse_work`] for a parse or compilation whose parsing and
/// `xml:base` resolution shared the query's remainder as one work ceiling: a
/// refusal at that ceiling is the query's own refusal.
fn charge_pass_work<T, S: TransformScratch>(
    reported: Reported<T, ParseUsage>,
    budgets: (&XmlParseWorkBudget, &XmlBaseResolutionBudget),
    scratch: &S,
) -> Result<Result<T, Error>, TransformError> {
    match charge_parse_work(reported, budgets, scratch)? {
        Err(Error::Budget {
            kind: BudgetKind::AggregateWork,
            actual,
            ..
        }) => Err(scratch.charge(actual).err().map_or_else(
            // The total passed the remainder the pass was given, so the query
            // refuses it like any other step.
            || TransformError::Xslt("XSLT parser work exceeded the query's remainder".into()),
            TransformError::from,
        )),
        outcome => Ok(outcome),
    }
}

/// Debit `used` bytes of admitted parser work from the operation and the query.
fn debit_parse_work<S: TransformScratch>(
    used: usize,
    xml_parse: &XmlParseWorkBudget,
    scratch: &S,
) -> Result<(), TransformError> {
    xml_parse.charge_policy(used)?;
    scratch.charge(used)?;
    Ok(())
}

/// Why no stylesheet document could be assembled, with `held` workspace bytes
/// already spent by earlier stages.
fn stylesheet_unavailable(
    unavailable: Unavailable,
    allowance: &Allowance,
    held: usize,
) -> TransformError {
    match unavailable {
        Unavailable::Missing => {
            TransformError::UnsupportedTransform("XSLT transform requires a stylesheet".into())
        }
        Unavailable::Exceeds(needed) => allowance.workspace_error(held.saturating_add(needed)),
        Unavailable::Refused(error) => error,
    }
}

/// Apply the XML input policy to assembled stylesheet text.
fn preflight_stylesheet<S: TransformScratch>(
    text: &str,
    budget: &TransformExecutionBudget,
    xml_parse: &XmlParseWorkBudget,
    scratch: &S,
) -> Result<(), TransformError> {
    // The stylesheet is element content, which cannot hold a document type declaration.
    let settings = DocumentParseSettings {
        allow_dtd: false,
        ..budget.xml_parse_settings
    };
    crate::document::preflight_xml_limits(text, settings, xml_parse, scratch.dom_storage())
        .map_err(|error| super::map_transform_xml_parse_error(error, settings))
}

/// Compile assembled stylesheet text, of base URI `base`, within `workspace`
/// owned bytes; its imports and includes are read through `access`, or
/// refused without it.
fn compile_stylesheet<S: TransformScratch>(
    (text, base): (&str, Option<(&str, usize)>),
    semantics: XsltStylesheetSemantics,
    workspace: usize,
    allowance: &Allowance,
    access: Option<&Arc<Access>>,
    (xml_parse, xml_base): (&XmlParseWorkBudget, &XmlBaseResolutionBudget),
    scratch: &S,
) -> Result<Result<crate::xslt::Stylesheet, Error>, TransformError> {
    fn compile<R: Resolver>(
        resolver: Arc<R>,
        budget: CompileBudget,
        semantics: XsltStylesheetSemantics,
        (text, base): (&str, Option<(&str, usize)>),
        unwound: &Arc<crate::xslt::UnwoundUsage<ParseUsage>>,
    ) -> Reported<crate::xslt::Stylesheet, ParseUsage> {
        // The stylesheet's own xml:base values continue the chain its base
        // was resolved from (XML Base section 4.2).
        let (base, components) =
            base.map_or((None, 0), |(base, components)| (Some(base), components));
        Compiler::new(resolver, budget)
            .unbound_prefix_lists(match semantics {
                XsltStylesheetSemantics::Specification => UnboundPrefixLists::Reject,
                XsltStylesheetSemantics::Libxmlsec1 => UnboundPrefixLists::Ignore,
            })
            .base_components(components)
            .with_unwound_usage(Arc::clone(unwound))
            .compile_reported(text, base)
    }
    // Each document of the graph is held to the document size on its own: the
    // stylesheet by its preflight, each module by its octets when it is read
    // and by its decoded text when the engine admits it. Together the modules
    // are held to the external total by their octets, and decoding them to
    // the workspace and parse work, so the compiler's sum of decoded lengths,
    // a different measure, adds no limit of its own.
    let graph_bytes = if access.is_some() {
        usize::MAX
    } else {
        allowance.max_document_bytes
    };
    let budget = CompileBudget::new(
        graph_bytes,
        external_resources(access),
        allowance.max_recursion,
        workspace,
    )
    .with_parse_work_bytes(parse_work_limit(xml_parse, scratch))
    .with_xml_base(xml_base_limit(xml_base, scratch))
    .with_work_bytes(scratch.work_remaining());
    // A panic from the caller's source while a module is read unwinds the
    // compilation past its report; the work it admitted is debited all the same.
    let unwound = Arc::new(crate::xslt::UnwoundUsage::new());
    let settled = SettleUnwoundCompile {
        unwound: &unwound,
        budgets: (xml_parse, xml_base),
        scratch,
    };
    let reported = match access {
        // A module read while compiling is admitted within what compiling
        // still has, and its checks are reported with the compilation's work.
        Some(access) => compile(
            Arc::clone(access),
            budget,
            semantics,
            (text, base),
            &unwound,
        ),
        None => compile(
            Arc::new(NoResolver),
            budget,
            semantics,
            (text, base),
            &unwound,
        ),
    };
    drop(settled);
    charge_pass_work(reported, (xml_parse, xml_base), scratch)
}

/// How many modules or documents a stylesheet may read: none without a
/// grant. With one their count needs no limit of its own: each read's bytes
/// are charged to the operation's external-resource limits and each
/// `document()` call to its XSLT work.
fn external_resources(access: Option<&Arc<Access>>) -> usize {
    if access.is_some() { usize::MAX } else { 0 }
}

/// Parse decoded transform input within `workspace` owned bytes.
fn parse_source<S: TransformScratch>(
    xml: &str,
    base_uri: Option<&str>,
    allow_dtd: bool,
    workspace: usize,
    allowance: &Allowance,
    (xml_parse, xml_base): (&XmlParseWorkBudget, &XmlBaseResolutionBudget),
    scratch: &S,
) -> Result<Result<Document, Error>, TransformError> {
    let (entity_references, entity_expansion_bytes) = if allow_dtd {
        (
            crate::hard_limits::XML_ENTITY_EXPANSION_CEILING as usize,
            crate::hard_limits::XML_ENTITY_EXPANSION_WORK_BYTE_CEILING,
        )
    } else {
        (0, 0)
    };
    charge_pass_work(
        Document::parse_with_budget_reported(
            xml,
            // XSLT 1.0 sections 3.3 and 12.4 require relative NDATA system IDs
            // to resolve against the resource containing their declaration.
            // https://www.w3.org/TR/1999/REC-xslt-19991116#unparsed-entities
            base_uri,
            ParseBudget::new(
                allowance.max_document_bytes,
                allowance.max_nodes,
                allowance.max_depth,
                entity_references,
                entity_expansion_bytes.min(workspace),
                workspace,
            )
            .with_owned_bytes(workspace)
            .with_parse_work_bytes(parse_work_limit(xml_parse, scratch))
            .with_xml_base(xml_base_limit(xml_base, scratch))
            .with_work_bytes(scratch.work_remaining()),
        ),
        (xml_parse, xml_base),
        scratch,
    )
}

/// Decoded transform input text.
type DecodedInput<'i, S> = crate::xml_input_shared::Decoded<
    'i,
    <<S as TransformScratch>::Decoder as crate::xml_input_shared::DecodeStorage>::Text,
>;

/// Decode the transform input into the query's account and apply the XML input
/// policy the engine's parser does not; returns the text and the workspace
/// bytes its decoded copy holds.
fn decode_input<'i, S: TransformScratch>(
    input: &'i [u8],
    settings: DocumentParseSettings,
    storage: &WorkspaceDecoder<'_, S>,
    xml_parse: &XmlParseWorkBudget,
) -> Result<(DecodedInput<'i, S>, usize), TransformError> {
    let scratch = storage.scratch;
    super::check_xml_octets(input, settings)?;
    xml_parse.charge_policy(input.len())?;
    let xml =
        crate::xml_input_shared::decode_xml_in(input, settings.max_bytes, |_, _| Ok(()), storage)
            .map_err(|error| match error {
            DecodeFailure::Encoding(error) => super::map_transform_xml_decode_error(error),
            DecodeFailure::Refused(error) => error,
        })?;
    let held = match &xml {
        crate::xml_input_shared::Decoded::Borrowed(_) => 0,
        crate::xml_input_shared::Decoded::Owned(text) => S::decoded_capacity(text),
    };
    // The query pays for each of the adapter's lexical passes before it runs.
    reject_document_type(xml.as_ref(), settings, scratch)?;
    // The engine's parser does not count namespace bindings or apply the rest of
    // the operation's XML input policy itself.
    scratch.charge(xml.as_ref().len())?;
    crate::document::preflight_xml_limits(xml.as_ref(), settings, xml_parse, scratch.dom_storage())
        .map_err(|error| super::map_transform_xml_parse_error(error, settings))?;
    Ok((xml, held))
}

/// What the transform reads.
#[derive(Clone, Copy)]
pub(super) enum Input<'i, 'n, D: DomStorage> {
    /// Octets in storage of `storage` bytes that live through the transform,
    /// read from the resource at `base_uri`.
    Octets {
        bytes: &'i [u8],
        storage: usize,
        base_uri: Option<&'i str>,
    },
    /// A node-set, which `XMLDSig` 1.1 section 4.4.3.2 converts with inclusive
    /// C14N 1.0; the engine receives the constructs of that canonical form
    /// rather than parsing its octets.
    Nodes {
        document: &'i crate::xml::dom::Document<'n, D>,
        visibility: &'i dyn crate::c14n::NodeVisibility<D>,
        /// The URI of the resource the nodes were parsed from, when they
        /// were: their base.
        base_uri: Option<&'i str>,
    },
}

impl<'i, D: DomStorage> Input<'i, '_, D> {
    /// Bytes of storage the input holds through the transform.
    const fn storage(self) -> usize {
        match self {
            Self::Octets { storage, .. } => storage,
            Self::Nodes { .. } => 0,
        }
    }

    /// Bring the input into the query's storage and apply the XML input
    /// policy the engine's parser does not: decode octets, or record a
    /// node-set's canonical constructs. Returns the source and the workspace
    /// bytes it holds.
    fn prepare<S: TransformScratch>(
        self,
        settings: DocumentParseSettings,
        storage: &WorkspaceDecoder<'_, S>,
        budget: &TransformExecutionBudget,
        xml_parse: &XmlParseWorkBudget,
    ) -> Result<(PreparedInput<'i, S>, usize), TransformError> {
        Ok(match self {
            Self::Octets {
                bytes, base_uri, ..
            } => {
                let (xml, decoded) = decode_input(bytes, settings, storage, xml_parse)?;
                (Source::Text { xml, base_uri }, decoded)
            }
            Self::Nodes {
                document,
                visibility,
                base_uri,
            } => {
                let tape = source::record(
                    (document, visibility),
                    settings,
                    budget,
                    storage.scratch,
                    (storage.limit, storage.held),
                )?;
                let held = tape.held_bytes();
                (Source::Nodes { tape, base_uri }, held)
            }
        })
    }
}

/// [`Input`] ready for the engine: decoded text, or a node-set's tape, with
/// the base URI of the resource it came from.
enum Source<'i, T, P> {
    Text { xml: T, base_uri: Option<&'i str> },
    Nodes { tape: P, base_uri: Option<&'i str> },
}

/// [`Source`] in the storage of the query's scratch `S`.
type PreparedInput<'i, S> = Source<'i, DecodedInput<'i, S>, source::Tape<'i, S>>;

impl<T: AsRef<str>, S: TransformScratch> Source<'_, T, source::Tape<'_, S>> {
    /// The engine's source document within `workspace` owned bytes.
    fn document(
        self,
        settings: DocumentParseSettings,
        workspace: usize,
        budget: &TransformExecutionBudget,
        xml_parse: &XmlParseWorkBudget,
        scratch: &S,
    ) -> Result<Result<Document, Error>, TransformError> {
        match self {
            Self::Text { xml, base_uri } => parse_source(
                xml.as_ref(),
                base_uri,
                settings.allow_dtd,
                workspace,
                &budget.xslt,
                (xml_parse, budget.xml_base_resolution()),
                scratch,
            ),
            Self::Nodes { tape, base_uri } => {
                source::build(&tape, base_uri, workspace, budget, xml_parse, scratch)
            }
        }
    }
}

/// Apply the stylesheet of `parameter` to `input` and return the serialized
/// result; the stylesheet reads what `stylesheets` lets it read.
#[allow(clippy::too_many_arguments)]
pub(super) fn execute<'d, S: TransformScratch, D: DomStorage, N: DomStorage>(
    parameter: XsltParameter<'_>,
    input: Input<'_, '_, N>,
    semantics: XsltStylesheetSemantics,
    allow_dtd: bool,
    stylesheets: super::StylesheetBinding<'_>,
    budget: &TransformExecutionBudget,
    xml_parse: &XmlParseWorkBudget,
    scratch: &S,
) -> Result<ExecutionData<'d, S, D>, TransformError> {
    let settings = DocumentParseSettings {
        allow_dtd,
        ..budget.xml_parse_settings
    };
    let grant = Grant::of(stylesheets, settings, xml_parse);
    let outcome = transform(
        parameter,
        input,
        (semantics, allow_dtd, stylesheets.document_base),
        grant.as_ref().map(|grant| &grant.access),
        budget,
        xml_parse,
        scratch,
    );
    match grant {
        Some(grant) => grant.settle(outcome),
        None => outcome,
    }
}

/// A stylesheet's reading for one transform: the resolver over the caller's
/// source and the operation's external-resource budget it settles into.
struct Grant<'b> {
    access: Arc<Access>,
    budget: &'b ExternalResourceBudget,
}

/// What the reads took is charged however the transform ends, a source's
/// panic included: a caller that catches it may go on with the operation,
/// whose budget then holds those octets. The reads were held to what the
/// total left, so the charge fits it.
impl Drop for Grant<'_> {
    fn drop(&mut self) {
        self.budget.charge_total(self.access.taken());
    }
}

impl<'b> Grant<'b> {
    /// The reading `binding` grants: none without a source, a budget, or an
    /// external location the policy admits. Each resource read is XML input
    /// of the operation under `settings`, admitted by the engine within the
    /// parser work and workspace it still has.
    fn of(
        binding: super::StylesheetBinding<'b>,
        settings: DocumentParseSettings,
        xml_parse: &XmlParseWorkBudget,
    ) -> Option<Self> {
        let (Some(source), Some(budget)) = (binding.source, binding.budget) else {
            return None;
        };
        let locations = binding.locations;
        if !locations.allows_location(ExternalUriLocation::Local)
            && !locations.allows_location(ExternalUriLocation::Remote)
        {
            return None;
        }
        let xml = XmlInput {
            settings,
            maximum: xml_parse.maximum(),
        };
        let access = if budget.admit().is_ok() && !budget.stylesheet_reads_refused() {
            Access::new(
                Arc::clone(source),
                locations,
                (budget.per_resource(), budget.remaining_total()),
                budget.reservation(),
                xml,
            )
        } else {
            // An earlier refusal ended the operation's reading.
            Access::closed(Arc::clone(source), xml)
        };
        Some(Self {
            access: Arc::new(access),
            budget,
        })
    }

    /// Charges what the reads took to the operation's budgets, and makes a
    /// refused read the transform's failure: a refusal never becomes a
    /// `document()` that selects nothing.
    fn settle<T>(self, outcome: Result<T, TransformError>) -> Result<T, TransformError> {
        // Each read was held to the per-resource limit and to what remained
        // of the total when it was read, so together they fit the total;
        // their sum is no single resource. Their parse work the engine
        // reported with its own. The charge is made first, as the grant
        // goes ([`Drop`]), so the refusals below see the total it leaves.
        let budget = self.budget;
        let refused = self.access.refusal();
        drop(self);
        // The supplied resources the reads took left the operation's
        // reservation as they were read, so a refusal below counts only what
        // is still held for others.
        let refusal = |reason| -> TransformError {
            PolicyViolation::Uri {
                operation: "XSLT transform",
                reason,
            }
            .into()
        };
        let caller = || refusal("the caller refused the stylesheet resource");
        match refused {
            None => outcome,
            // A refusal of one resource, for its location or as XML input,
            // fails this transform and ends no other read: another
            // Reference's stylesheet, or a later part of a split chain, still
            // reads what the policy admits. Only a limit or the caller ends
            // the operation's reads (`ReadsEnded`).
            Some(Refusal::Location) => Err(refusal(
                "the stylesheet resource's location is not permitted",
            )),
            Some(Refusal::Caller) => {
                budget.refuse_stylesheet_reads();
                Err(caller())
            }
            Some(Refusal::Oversize(bytes)) => Err(budget.refuse_stylesheet_resource(bytes)),
            Some(Refusal::Closed) if budget.stylesheet_reads_refused() => Err(caller()),
            Some(Refusal::Closed) => budget.admit().and(outcome),
            Some(Refusal::Xml(error)) => Err(error),
        }
    }
}

/// [`execute`] reading through `access`.
fn transform<'d, S: TransformScratch, D: DomStorage, N: DomStorage>(
    parameter: XsltParameter<'_>,
    input: Input<'_, '_, N>,
    (semantics, allow_dtd, document_base): (XsltStylesheetSemantics, bool, Option<&str>),
    access: Option<&Arc<Access>>,
    budget: &TransformExecutionBudget,
    xml_parse: &XmlParseWorkBudget,
    scratch: &S,
) -> Result<ExecutionData<'d, S, D>, TransformError> {
    // Octets are decoded first, into the query's own account; compilation,
    // the source document and execution then share one workspace from what
    // remains: each stage receives what the earlier ones still hold
    // subtracted from it.
    let allowance = &budget.xslt;
    // The base the stylesheet compiles under is held from here until the
    // transform ends, beside what the parameter carries and the input holds.
    let input_storage = input.storage();
    let (base, carried) =
        parameter.held_base((semantics, document_base), budget, input_storage, scratch)?;
    let available = allowance
        .max_workspace
        .checked_sub(carried)
        .ok_or_else(|| allowance.workspace_error(carried))?;
    let settings = DocumentParseSettings {
        allow_dtd,
        ..budget.xml_parse_settings
    };
    let storage = WorkspaceDecoder {
        scratch,
        limit: available,
        held: carried,
    };
    let (source, decoded) = input.prepare(settings, &storage, budget, xml_parse)?;

    // Copies a parsed stylesheet carries stay in the workspace until the transform ends.
    let available = allowance
        .max_workspace
        .checked_sub(carried + decoded)
        .ok_or_else(|| allowance.workspace_error(carried.saturating_add(decoded)))?;
    // Query-owned text and lexical preflight precede the opaque native lease:
    // both allocate and charge through the same current Work, never a new account.
    let stylesheet = parameter
        .document_in(semantics, available, scratch, &mut |units| {
            allowance.serialize(units)?;
            scratch.charge(units).map_err(TransformError::from)
        })
        .map_err(|unavailable| {
            stylesheet_unavailable(unavailable, allowance, carried.saturating_add(decoded))
        })?;
    // Validate constructed UTF-8 once, after admission, and borrow that view
    // throughout preflight and compilation rather than rescanning on access.
    scratch.charge(stylesheet.len())?;
    let stylesheet_text = stylesheet.text();
    preflight_stylesheet(stylesheet_text, budget, xml_parse, scratch)?;
    // Text assembled with inherited declarations lives in the workspace until compiled.
    let assembled = stylesheet.capacity();
    // The kept base holds its own reservation from the query, as accounted
    // input owns its allocation: the opaque engine lease excludes both, while
    // every peak calculation includes them, so each is counted once.
    let base_held = base.as_ref().map_or(0, |base| base.held);
    let maximum = allowance
        .max_workspace
        .checked_sub(assembled + decoded)
        .and_then(|remaining| remaining.checked_sub(input_storage + base_held))
        .ok_or_else(|| {
            allowance.workspace_error(carried.saturating_add(assembled).saturating_add(decoded))
        })?;
    let (reservation, reserved) = scratch.reserve_workspace(maximum)?;
    // Both fit the workspace beside the lease, so the sum cannot overflow.
    let reserved = reserved + input_storage + base_held;
    let workspace = reserved + assembled + decoded;
    let fail = |error, phase, held| map_error(error, phase, held, allowance, workspace, scratch);
    let exhausted = |needed: usize| Error::Budget {
        kind: BudgetKind::OwnedBytes,
        limit: workspace,
        actual: needed,
    };
    let compile_workspace = reserved
        .checked_sub(carried)
        .ok_or_else(|| fail(exhausted(carried), Phase::Stylesheet, 0))?;
    let compiled = compile_stylesheet(
        (stylesheet_text, base.as_ref().map(HeldBase::compile_base)),
        semantics,
        compile_workspace,
        allowance,
        access,
        (xml_parse, budget.xml_base_resolution()),
        scratch,
    )?
    .map_err(|error| fail(error, Phase::Stylesheet, carried + assembled + decoded))?;
    // Compilation no longer borrows the text. Release its actual allocation,
    // then admit that capacity for later engine stages while the first lease
    // continues to cover the compiled tree. A competing query may get it first.
    drop(stylesheet);
    let (execution_reservation, reclaimed) = scratch.reserve_workspace(assembled)?;
    let workspace = reserved + reclaimed + decoded;
    let fail = |error, phase, held| map_error(error, phase, held, allowance, workspace, scratch);
    // Both fit the workspace, so their sum cannot overflow.
    let held = carried + compiled.retained_bytes() + decoded;

    let source_workspace = workspace
        .checked_sub(held)
        .ok_or_else(|| fail(exhausted(held), Phase::Input, 0))?;
    let source = source
        .document(settings, source_workspace, budget, xml_parse, scratch)?
        .map_err(|error| fail(error, Phase::Input, held))?;
    let (input_reservation, reclaimed_input) = if decoded == 0 {
        (None, 0)
    } else {
        let (reservation, reclaimed) = scratch.reserve_workspace(decoded)?;
        (Some(reservation), reclaimed)
    };
    let workspace = workspace - decoded + reclaimed_input;
    let fail = |error, phase, held| map_error(error, phase, held, allowance, workspace, scratch);
    let held = (held - decoded)
        .checked_add(source.retained_bytes())
        .ok_or_else(|| fail(exhausted(usize::MAX), Phase::Input, 0))?;

    let output = run_stylesheet(
        compiled,
        source,
        (workspace, held),
        allowance,
        (access, xml_parse, budget.xml_base_resolution()),
        scratch,
    )?;
    // The native output sits inside the workspace reservations. An accounted
    // query moves its charge to a reservation of its own before copying.
    drop(input_reservation);
    drop(execution_reservation);
    drop(reservation);
    output_data(output, carried, allowance, scratch)
}

/// Debits, when dropped after an execution unwound, the work the engine
/// recorded in `unwound`, as a returning execution's report is debited.
struct SettleUnwound<'a, S: TransformScratch> {
    unwound: &'a crate::xslt::UnwoundUsage<ExecutionUsage>,
    allowance: &'a Allowance,
    budgets: (&'a XmlParseWorkBudget, &'a XmlBaseResolutionBudget),
    scratch: &'a S,
}

impl<S: TransformScratch> Drop for SettleUnwound<'_, S> {
    fn drop(&mut self) {
        // Recorded only when the execution unwound.
        let Some(usage) = self.unwound.get() else {
            return;
        };
        // The engine admitted this work within what each budget offered, so
        // the debits fit; while the panic unwinds there is no caller to give
        // a refusal to, so each result is dropped.
        drop(charge_parse_work(
            Reported {
                outcome: Ok(()),
                usage: ParseUsage {
                    parse_work_bytes: usage.parse_work_bytes,
                    xml_base_bytes: usage.xml_base_bytes,
                },
            },
            self.budgets,
            self.scratch,
        ));
        self.allowance.admit(&usage);
        let work = WORK_KINDS
            .into_iter()
            .try_fold(usage.serialized_bytes, |total, kind| {
                total.checked_add(admitted(&usage, kind))
            });
        if let Some(work) = work {
            drop(self.scratch.charge(work));
        }
    }
}

/// Debits, when dropped after a compilation unwound, the parser work the
/// compiler recorded in `unwound`, as a returning compilation's report is.
struct SettleUnwoundCompile<'a, S: TransformScratch> {
    unwound: &'a crate::xslt::UnwoundUsage<ParseUsage>,
    budgets: (&'a XmlParseWorkBudget, &'a XmlBaseResolutionBudget),
    scratch: &'a S,
}

impl<S: TransformScratch> Drop for SettleUnwoundCompile<'_, S> {
    fn drop(&mut self) {
        // Recorded only when the compilation unwound.
        let Some(usage) = self.unwound.get() else {
            return;
        };
        // As for an execution: the work fits what was offered, and a refusal
        // has no caller to go to while the panic unwinds.
        drop(charge_pass_work(
            Reported {
                outcome: Ok(()),
                usage,
            },
            self.budgets,
            self.scratch,
        ));
    }
}

/// Execute `compiled` over `source` with `resolver`, within the work, parse
/// and `xml:base` limits given, recording its work in `unwound` if it unwinds.
fn run<R: Resolver + 'static>(
    compiled: &crate::xslt::Stylesheet,
    source: Document,
    resolver: Arc<R>,
    (work_ceiling, parse_work, xml_base): (usize, usize, crate::xslt::XmlBaseBudget),
    budget: ExecutionBudget,
    unwound: &Arc<crate::xslt::UnwoundUsage<ExecutionUsage>>,
) -> Reported<crate::xslt::TransformResult, ExecutionUsage> {
    compiled.execute_owned_reported(
        source,
        &Parameters::new(),
        ExecutionEnvironment::new(resolver)
            .with_work_ceiling(work_ceiling)
            .with_parse_work_bytes(parse_work)
            .with_xml_base(xml_base)
            .with_unwound_usage(Arc::clone(unwound)),
        ExecutionOptions {
            budget,
            initial_mode: None,
            initial_template: None,
        },
    )
}

/// Run `compiled` over `source` within `workspace` bytes, `held` of which
/// earlier stages still hold, and admit the work it spent.
#[expect(
    clippy::expect_used,
    reason = "each work kind is bounded by the policy work ceiling, so their sum fits usize"
)]
fn run_stylesheet<S: TransformScratch>(
    compiled: crate::xslt::Stylesheet,
    source: Document,
    (workspace, held): (usize, usize),
    allowance: &Allowance,
    (access, xml_parse, xml_base): (
        Option<&Arc<Access>>,
        &XmlParseWorkBudget,
        &XmlBaseResolutionBudget,
    ),
    scratch: &S,
) -> Result<Vec<u8>, TransformError> {
    let fail = |error, phase, held| map_error(error, phase, held, allowance, workspace, scratch);
    // The engine opens its owned-byte count with the source's text length, which the
    // tree held above already covers; that opening charge is granted on top.
    let opening = source.source_bytes();
    let execution_workspace = workspace
        .checked_sub(held)
        .and_then(|free| free.checked_add(opening))
        .ok_or_else(|| {
            fail(
                Error::Budget {
                    kind: BudgetKind::OwnedBytes,
                    limit: workspace,
                    actual: held,
                },
                Phase::Execution,
                0,
            )
        })?;
    // The query's remainder bounds the work of every kind together, so the engine
    // stops where the query would refuse it rather than after the policy allows.
    let ceiling = scratch.work_remaining();
    // A document() target's parser passes are the operation's parse work, and
    // every xml:base the execution resolves is of its XML Base budget, both
    // within the query's work.
    let limits = (
        ceiling,
        parse_work_limit(xml_parse, scratch),
        xml_base_limit(xml_base, scratch),
    );
    let budget = allowance.execution_budget(execution_workspace, external_resources(access));
    // A panic from the caller's source unwinds the execution past its report;
    // the work it admitted until then is debited all the same.
    let unwound = Arc::new(crate::xslt::UnwoundUsage::new());
    let settled = SettleUnwound {
        unwound: &unwound,
        allowance,
        budgets: (xml_parse, xml_base),
        scratch,
    };
    let reported = match access {
        Some(access) => run(
            &compiled,
            source,
            Arc::clone(access),
            limits,
            budget,
            &unwound,
        ),
        None => run(
            &compiled,
            source,
            Arc::new(NoResolver),
            limits,
            budget,
            &unwound,
        ),
    };
    drop(settled);
    drop(compiled);
    // A failed execution spends its work too, and later references and signatures
    // of the operation draw on the same allowance. The error reports the totals
    // before this execution's work is admitted.
    let usage = reported.usage;
    let work = WORK_KINDS
        .into_iter()
        .try_fold(usage.serialized_bytes, |total, kind| {
            total.checked_add(admitted(&usage, kind))
        })
        .expect("each kind is bounded by the policy work ceiling");
    let parsed = charge_parse_work(
        Reported {
            outcome: reported.outcome,
            usage: ParseUsage {
                parse_work_bytes: usage.parse_work_bytes,
                xml_base_bytes: usage.xml_base_bytes,
            },
        },
        (xml_parse, xml_base),
        scratch,
    );
    let outcome = match parsed {
        Err(error) => Err(error),
        Ok(outcome) => match outcome {
            Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                actual,
                ..
            }) => Err(scratch.charge(actual).err().map_or_else(
                // The query's remainder was the ceiling, so charging the total the
                // engine asked for is refused like any other step of the query.
                || TransformError::Xslt("XSLT work exceeded the query's remainder".into()),
                TransformError::from,
            )),
            // The engine's owned-byte total includes the opening charge `held` already counts:
            // it reports a resolver's workspace refusal, which counts the read's own octets,
            // in the run's units too, so the total is never below that charge.
            Err(Error::Budget {
                kind: BudgetKind::OwnedBytes,
                limit,
                actual,
            }) if actual != usize::MAX => Err(fail(
                Error::Budget {
                    kind: BudgetKind::OwnedBytes,
                    limit,
                    actual: actual - opening,
                },
                Phase::Execution,
                held,
            )),
            outcome => outcome.map_err(|error| fail(error, Phase::Execution, held)),
        },
    };
    allowance.admit(&usage);
    // The ceiling admitted at most the remainder, so this fits.
    scratch.charge(work)?;
    Ok(outcome?.serialized.bytes)
}

/// Move the engine's native output into the query's storage.
fn output_data<'d, S: TransformScratch, D: DomStorage>(
    output: Vec<u8>,
    carried: usize,
    allowance: &Allowance,
    scratch: &S,
) -> Result<ExecutionData<'d, S, D>, TransformError> {
    if !S::ACCOUNTED {
        return Ok(ExecutionData::NativeBinary(output));
    }
    // The empty accounted buffer reserves exactly output.len() on append.
    // Both copies and carried stylesheet storage must fit the XSLT peak,
    // independently of the query account's remaining memory. Refuse before
    // allocating the copy; dropping engine leases must not reset this limit.
    let peak = output
        .capacity()
        .checked_add(output.len())
        .and_then(|bytes| bytes.checked_add(carried))
        .ok_or_else(|| allowance.workspace_error(usize::MAX))?;
    if peak > allowance.max_workspace {
        return Err(allowance.workspace_error(peak));
    }
    // Reserve the output's own charge so the account sees both copies.
    let (output_reservation, granted) = scratch.reserve_workspace(output.capacity())?;
    if granted < output.capacity() {
        return Err(structured_asn1::memory::MemoryError::LimitExceeded.into());
    }
    let mut accounted = scratch.bytes();
    accounted.append(&output)?;
    drop(output);
    drop(output_reservation);
    Ok(ExecutionData::Accounted(accounted))
}
