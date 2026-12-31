//! Transform pipeline for `XMLDSig` `<Reference>` processing.
//!
//! Implements [XMLDSig §6.6](https://www.w3.org/TR/xmldsig-core1/#sec-Transforms):
//! each `<Reference>` specifies a chain of transforms applied sequentially to
//! produce bytes for digest computation.
//!
//! Template-owned and original/current-query parameters expose borrowed
//! instruction views to one execution state machine, including its binary/XML
//! adapters and terminal canonicalization.
//!
//! ## Supported transforms
//!
//! | Transform | Direction | Priority |
//! |-----------|-----------|----------|
//! | Enveloped signature | NodeSet → NodeSet | P0 (SAML) |
//! | Inclusive C14N 1.0/1.1 | NodeSet → Binary | P0 |
//! | Exclusive C14N 1.0 | NodeSet → Binary | P0 |
//! | Base64 decode | NodeSet/Binary → Binary | P1 |
//! | XPath 1.0 | NodeSet → NodeSet | P1 |
//! | XPath Filter 2.0 | NodeSet → NodeSet | P1 |

use crate::collections::Set;
use crate::xml_input_shared::DecodeStorage as _;
#[cfg(feature = "xslt")]
use alloc::rc::Rc;
use alloc::{borrow::ToOwned, boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::cell::Cell;

#[cfg(feature = "external-tree")]
mod caller_nodes;
mod parameters;
mod relationship;
mod source;
mod stylesheet;
#[cfg(feature = "xslt")]
mod xslt;
pub(crate) use parameters::ParseStorage;
pub(super) use parameters::{Diagnostic, current_diagnostic};
pub(super) use parameters::{Expression as ExpressionParameter, Filter as FilterParameter};
use parameters::{Instruction, View as InstructionView};
pub(crate) use relationship::validate_edition as validate_relationship_chain;
pub use relationship::{RELATIONSHIP_TRANSFORM_URI, RelationshipSelector};
pub use stylesheet::{
    StylesheetResource, StylesheetResourcePurpose, StylesheetResourceRefused, StylesheetResources,
};
#[cfg(feature = "xslt")]
pub use xslt::XsltStylesheet;

use crate::xml::dom::storage::names::NameStorage;
use crate::xml::dom::storage::{Native as NativeDom, Storage as DomStorage};
use crate::xml::dom::{Document, Node, NodeId, NodeType};
use sha2::{Digest as _, Sha256};
use structured_base64::STANDARD;

use super::base64_stream::is_rfc2045_base64_byte;
use super::caller::{CallerAllowance, CallerData, CallerDataKind, CallerElement, CallerInput};
use super::parse::XMLDSIG_NS;
use super::types::projection::{Keys, NativeKeys, PaidKeys, Projection};
use super::types::{
    NodeSetMaterializationBudget, TransformData, TransformError, transform_resource_limit,
};
use super::whitespace::is_xml_whitespace_only;
use super::xpath::{
    XPathDocumentRelation, XPathWorkBudget, is_xpath_whitespace,
    xpath_may_read_mutable_character_data,
};
use crate::c14n::scratch::{Bytes as _, List as _, Native, Scratch};
use crate::c14n::xml_base::XmlBaseResolutionBudget;
use crate::c14n::{self, C14nAlgorithm};
use crate::document::{
    DocumentParseSettings, StreamingWork, XmlDocumentError, XmlParseWorkBudget,
    parse_borrowed_with_settings_and_budget,
};
#[cfg(test)]
use crate::hard_limits::XML_DOCUMENT_NODE_CEILING;

/// The algorithm URI for the enveloped signature transform.
pub const ENVELOPED_SIGNATURE_URI: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// The algorithm URI for the Base64 decode transform.
pub const BASE64_TRANSFORM_URI: &str = "http://www.w3.org/2000/09/xmldsig#base64";
/// The algorithm URI for the `XPath` 1.0 transform.
pub const XPATH_TRANSFORM_URI: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
/// The algorithm URI for the `XPath` Filter 2.0 transform.
pub const XPATH_FILTER2_TRANSFORM_URI: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
/// The algorithm URI for the XSLT transform, executed when the `xslt` feature is built.
pub const XSLT_TRANSFORM_URI: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";
/// Every transform and canonicalization URI this build executes: what an
/// absent transform allowlist admits, and what a policy denial removes from.
/// It names each kind a parsed transform reports as its algorithm.
///
/// ```
/// use xml_sec::xmldsig::transforms::implemented_transform_uris;
/// assert!(implemented_transform_uris().any(|uri| uri == "http://www.w3.org/2000/09/xmldsig#base64"));
/// ```
pub fn implemented_transform_uris() -> impl Iterator<Item = &'static str> {
    [
        ENVELOPED_SIGNATURE_URI,
        BASE64_TRANSFORM_URI,
        XPATH_TRANSFORM_URI,
        XPATH_FILTER2_TRANSFORM_URI,
        relationship::RELATIONSHIP_TRANSFORM_URI,
        #[cfg(feature = "xslt")]
        XSLT_TRANSFORM_URI,
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
        "http://www.w3.org/2006/12/xml-c14n11",
        "http://www.w3.org/2006/12/xml-c14n11#WithComments",
        "http://www.w3.org/2001/10/xml-exc-c14n#",
        "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    ]
    .into_iter()
}

/// Whether an element named `local_name` in `namespace` is an XSLT
/// stylesheet: XSLT 1.0 section 2.2 recognizes only `stylesheet` or
/// `transform` in the XSLT namespace, and reads any other root as a literal
/// result document.
///
/// # Examples
///
/// ```
/// use xml_sec::xmldsig::is_xslt_stylesheet_name;
///
/// let xslt = Some("http://www.w3.org/1999/XSL/Transform");
/// assert!(is_xslt_stylesheet_name(xslt, "stylesheet"));
/// assert!(is_xslt_stylesheet_name(xslt, "transform"));
/// assert!(!is_xslt_stylesheet_name(xslt, "template"));
/// assert!(!is_xslt_stylesheet_name(None, "stylesheet"));
/// ```
#[must_use]
pub fn is_xslt_stylesheet_name(namespace: Option<&str>, local_name: &str) -> bool {
    namespace == Some("http://www.w3.org/1999/XSL/Transform")
        && matches!(local_name, "stylesheet" | "transform")
}

/// The implicit default canonicalization URI applied when no explicit C14N
/// transform is present in a `<Reference>`.
pub const DEFAULT_IMPLICIT_C14N_URI: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
/// Maximum transforms accepted for one reference.
///
/// Execution retains one stack frame when a binary-to-node-set adapter parses
/// temporary XML, so this bounds recursion depth. The signature-wide C14N output
/// budget below bounds both total work and buffers retained by those frames.
pub const MAX_TRANSFORMS_PER_REFERENCE: usize = crate::hard_limits::REFERENCE_TRANSFORM_CEILING;
/// xmlsec1 donor vectors use this `XPath` expression as a compatibility form of
/// enveloped-signature exclusion.
#[cfg(feature = "xmldsig-sign")]
pub(super) const ENVELOPED_SIGNATURE_XPATH_PREFIX: &str = "dsig";
pub(super) const ENVELOPED_SIGNATURE_XPATH_EXPR: &str = "not(ancestor-or-self::dsig:Signature)";
pub(super) const MAX_XPATH_EXPRESSION_BYTES: usize =
    crate::hard_limits::XPATH_EXPRESSION_BYTE_CEILING;
pub(super) const MAX_XPATH_FILTERS: usize = crate::hard_limits::XPATH_FILTER_COUNT_CEILING;
/// Maximum `XPath` programs retained and compiled while parsing one `SignedInfo`.
///
/// Per-reference bounds remain necessary for transform shape, while this bound
/// prevents their multiplication across all references in one signature.
pub(super) const MAX_XPATH_EXPRESSIONS_PER_SIGNATURE: usize =
    crate::hard_limits::XPATH_EXPRESSION_COUNT_CEILING;
const MAX_XPATH_NAMESPACE_BINDINGS: usize = crate::hard_limits::XPATH_NAMESPACE_BINDING_CEILING;
const MAX_XPATH_NAMESPACE_BYTES: usize = crate::hard_limits::XPATH_NAMESPACE_BYTE_CEILING;
const MAX_BASE64_TRANSFORM_INPUT_BYTES: usize =
    crate::hard_limits::BASE64_TRANSFORM_INPUT_BYTE_CEILING;
const MAX_BASE64_TRANSFORM_OUTPUT_BYTES: usize =
    crate::hard_limits::BASE64_TRANSFORM_OUTPUT_BYTE_CEILING;
const MAX_C14N_OUTPUT_BYTES: usize = crate::hard_limits::CANONICALIZED_SIGNATURE_DATA_BYTE_CEILING;
/// Bound cumulative node-set visits performed by exclusion transforms.
const MAX_NODE_SET_FILTER_WORK: usize = crate::hard_limits::NODE_SET_FILTER_WORK_CEILING;

/// Namespace URI for Exclusive C14N `<InclusiveNamespaces>` elements.
const EXCLUSIVE_C14N_NS_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// Node returned by the `XMLDSig` `XPath` `here()` extension function.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XPathHereSemantics {
    /// Follow `XMLDSig`: return the `<XPath>` parameter element that contains
    /// the expression text.
    #[default]
    Specification,
    /// Match libxmlsec1, which returns the owning `<Transform>` element.
    ///
    /// This mode is opt-in because the two interpretations can select
    /// different data for the same signed XML document.
    XmlSecLegacy,
}

/// Policy-derived execution settings plus borrowed request-scoped ID registrations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TransformOptions<'r> {
    xpath_here_semantics: XPathHereSemantics,
    allow_internal_dtd: bool,
    opc_relationship_edition: crate::policy::OpcRelationshipEdition,
    relationship_target_mode_semantics: crate::policy::RelationshipTargetModeSemantics,
    xslt_stylesheet_semantics: crate::policy::XsltStylesheetSemantics,
    empty_digest_input: crate::policy::EmptyDigestInput,
    id_attributes: &'r [crate::xml::IdAttributeRegistration],
    callers: CallerBinding<'r>,
    /// The transforms the operation's policy admits, for a conversion the
    /// chain decides only while it runs.
    admission: crate::policy::TransformAdmission<'r>,
    #[cfg(feature = "xslt")]
    stylesheets: StylesheetBinding<'r>,
}

/// What a stylesheet of the operation may read: the caller's source, the
/// external locations the policy admits, and the operation's external
/// resource budget its reads are charged to. Without all three it reads
/// nothing.
#[cfg(feature = "xslt")]
#[derive(Clone, Copy)]
pub(crate) struct StylesheetBinding<'r> {
    pub(crate) source: Option<&'r alloc::sync::Arc<dyn StylesheetResources>>,
    pub(crate) locations: super::UriTypeSet,
    pub(crate) budget: Option<&'r super::uri::ExternalResourceBudget>,
    /// The base URI of the document the chain's `<Transform>` elements were
    /// read from, when it was retrieved from one: the base a stylesheet
    /// inherits before any `xml:base` (XML Base section 4.2).
    pub(crate) document_base: Option<&'r str>,
}

#[cfg(feature = "xslt")]
impl Default for StylesheetBinding<'_> {
    fn default() -> Self {
        Self {
            source: None,
            locations: super::UriTypeSet::NONE,
            budget: None,
            document_base: None,
        }
    }
}

#[cfg(feature = "xslt")]
impl core::fmt::Debug for StylesheetBinding<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StylesheetBinding")
            .field("source", &self.source.is_some())
            .field("locations", &self.locations)
            .field("budget", &self.budget.is_some())
            .field("document_base", &self.document_base)
            .finish()
    }
}

// Two bindings are the same request input when they name the same source and
// budget under the same locations.
#[cfg(feature = "xslt")]
impl PartialEq for StylesheetBinding<'_> {
    fn eq(&self, other: &Self) -> bool {
        let same_source = match (self.source, other.source) {
            (Some(left), Some(right)) => alloc::sync::Arc::ptr_eq(left, right),
            (None, None) => true,
            _ => false,
        };
        let same_budget = match (self.budget, other.budget) {
            (Some(left), Some(right)) => core::ptr::eq(left, right),
            (None, None) => true,
            _ => false,
        };
        same_source
            && same_budget
            && self.locations == other.locations
            && self.document_base == other.document_base
    }
}

#[cfg(feature = "xslt")]
impl Eq for StylesheetBinding<'_> {}

/// The operation's caller transforms, if it has any.
#[derive(Clone, Copy, Default)]
pub(crate) struct CallerBinding<'r>(Option<&'r dyn super::caller::CallerTransforms>);

impl core::fmt::Debug for CallerBinding<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(if self.0.is_some() {
            "CallerBinding(Some)"
        } else {
            "CallerBinding(None)"
        })
    }
}

// Two bindings are the same request input when they name the same resolver.
impl PartialEq for CallerBinding<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self.0, other.0) {
            (Some(left), Some(right)) => core::ptr::addr_eq(left, right),
            (None, None) => true,
            _ => false,
        }
    }
}

impl Eq for CallerBinding<'_> {}

pub(crate) struct TransformExecutionBudget {
    xpath: XPathWorkBudget,
    base64: Base64WorkBudget,
    c14n: C14nOutputBudget,
    node_filter: NodeFilterWorkBudget,
    node_set_materialization: NodeSetMaterializationBudget,
    xml_base_resolution: XmlBaseResolutionBudget,
    xml_parse_work: XmlParseWorkBudget,
    xml_parse_settings: DocumentParseSettings,
    state: TransformChainState,
    opc_workspace: relationship::WorkspaceBudget,
    /// Holds the one live digest state of each Reference this budget runs.
    digest_memory: structured_asn1::memory::Memory,
    /// Charged for digest input here; canonical output, Base64 input and
    /// parsing charge it through their own allowances.
    streaming: StreamingWork,
    #[cfg(feature = "xslt")]
    xslt: Rc<xslt::Allowance>,
}

impl Default for TransformExecutionBudget {
    fn default() -> Self {
        Self::from_resources(&crate::policy::ResourcePolicy::default())
    }
}

pub(super) struct NodeFilterWorkBudget {
    remaining: Cell<usize>,
    maximum: usize,
}

impl Default for NodeFilterWorkBudget {
    fn default() -> Self {
        Self {
            remaining: Cell::new(MAX_NODE_SET_FILTER_WORK),
            maximum: MAX_NODE_SET_FILTER_WORK,
        }
    }
}

impl NodeFilterWorkBudget {
    pub(super) fn charge(&self, entries: usize) -> Result<(), TransformError> {
        let consumed = self.maximum.saturating_sub(self.remaining.get());
        if !charge_byte_budget(&self.remaining, entries) {
            return Err(transform_resource_limit(
                crate::policy::resource_name::NODE_SET_FILTER_WORK,
                self.maximum,
                consumed.saturating_add(entries),
            ));
        }
        Ok(())
    }
}

/// One byte meter: remaining capacity and the ceiling it started from.
struct ByteBudget {
    remaining: Cell<usize>,
    maximum: usize,
}

struct Base64WorkBudget {
    input: ByteBudget,
    output: ByteBudget,
    streaming: StreamingWork,
}

struct C14nOutputBudget {
    remaining: Cell<usize>,
    max_bytes: usize,
    streaming: StreamingWork,
}

fn charge_byte_budget(remaining: &Cell<usize>, bytes: usize) -> bool {
    let Some(next) = remaining.get().checked_sub(bytes) else {
        remaining.set(0);
        return false;
    };
    remaining.set(next);
    true
}

impl Default for C14nOutputBudget {
    fn default() -> Self {
        Self::with_limit(MAX_C14N_OUTPUT_BYTES)
    }
}

impl C14nOutputBudget {
    fn with_limit(max_bytes: usize) -> Self {
        Self {
            remaining: Cell::new(max_bytes),
            max_bytes,
            streaming: StreamingWork::default(),
        }
    }

    fn remaining(&self) -> usize {
        self.remaining.get()
    }

    fn charge(&self, bytes: usize) -> Result<(), crate::policy::PolicyViolation> {
        let consumed = self.max_bytes.saturating_sub(self.remaining.get());
        if !charge_byte_budget(&self.remaining, bytes) {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::CANONICALIZED_BYTES,
                maximum: self.max_bytes,
                actual: consumed.saturating_add(bytes),
            });
        }
        self.streaming.charge(bytes)
    }

    fn exhaust(&self) {
        self.remaining.set(0);
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "the fixture document parses and fits the node-set ceiling; a failure is the test's failure"
)]
mod c14n_budget_regression_tests {
    use super::*;
    use crate::c14n::C14nMode;
    use crate::xml::dom::Document;
    use crate::xmldsig::types::NodeSet;

    #[test]
    fn bounded_c14n_failure_exhausts_the_shared_budget() {
        let document = Document::parse("<root><payload>more than eight bytes</payload></root>")
            .expect("test XML must parse");
        let budget = TransformExecutionBudget::with_c14n_limit(8);

        let error = execute_transforms_with_options_and_budget(
            document.root_element(),
            TransformData::NodeSet(
                NodeSet::entire_document_without_comments(&document)
                    .expect("test document must fit the node-set ceiling"),
            ),
            &[Transform::C14n(C14nAlgorithm::new(
                C14nMode::Inclusive1_0,
                false,
            ))],
            TransformOptions::default(),
            &budget,
        )
        .expect_err("canonicalized output must exceed the shared budget");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::CANONICALIZED_BYTES,
                maximum: 8,
                ..
            })
        ));
        assert_eq!(
            budget.remaining_c14n_output(),
            0,
            "a failed bounded render must not leave the same allowance reusable"
        );
    }
}

impl ByteBudget {
    fn new(maximum: usize) -> Self {
        Self {
            remaining: Cell::new(maximum),
            maximum,
        }
    }

    /// Bytes charged so far; `remaining` only decreases from `maximum`.
    fn consumed(&self) -> usize {
        self.maximum - self.remaining.get()
    }
}

impl Default for Base64WorkBudget {
    fn default() -> Self {
        Self {
            input: ByteBudget::new(MAX_BASE64_TRANSFORM_INPUT_BYTES),
            output: ByteBudget::new(MAX_BASE64_TRANSFORM_OUTPUT_BYTES),
            streaming: StreamingWork::default(),
        }
    }
}

impl Base64WorkBudget {
    fn charge_input(&self, bytes: usize) -> Result<(), TransformError> {
        let consumed = self.input.consumed();
        if !charge_byte_budget(&self.input.remaining, bytes) {
            return Err(transform_resource_limit(
                crate::policy::resource_name::BASE64_TRANSFORM_INPUT_BYTES,
                self.input.maximum,
                consumed.saturating_add(bytes),
            ));
        }
        self.streaming.charge(bytes).map_err(TransformError::from)
    }

    fn ensure_output_capacity(&self, bytes: usize) -> Result<(), TransformError> {
        if bytes > self.output.remaining.get() {
            return Err(transform_resource_limit(
                crate::policy::resource_name::BASE64_TRANSFORM_OUTPUT_BYTES,
                self.output.maximum,
                self.output.consumed().saturating_add(bytes),
            ));
        }
        Ok(())
    }

    fn charge_output(&self, bytes: usize) -> Result<(), TransformError> {
        self.ensure_output_capacity(bytes)?;
        let charged = charge_byte_budget(&self.output.remaining, bytes);
        debug_assert!(charged, "preflighted Base64 output charge must fit");
        Ok(())
    }
}

#[cfg(test)]
impl TransformExecutionBudget {
    pub(crate) fn with_xpath_limit(limit: usize) -> Self {
        Self {
            xpath: XPathWorkBudget::with_limit(limit),
            base64: Base64WorkBudget::default(),
            c14n: C14nOutputBudget::default(),
            node_filter: NodeFilterWorkBudget::default(),
            node_set_materialization: NodeSetMaterializationBudget::default(),
            xml_base_resolution: XmlBaseResolutionBudget::default(),
            xml_parse_work: XmlParseWorkBudget::from_resources(
                &crate::policy::ResourcePolicy::default(),
            ),
            xml_parse_settings: DocumentParseSettings::default(),
            state: TransformChainState::default(),
            opc_workspace: relationship::WorkspaceBudget::default(),
            digest_memory: super::digest::digest_memory(),
            streaming: StreamingWork::default(),
            #[cfg(feature = "xslt")]
            xslt: Rc::default(),
        }
    }

    fn with_node_filter_limit(limit: usize) -> Self {
        Self {
            xpath: XPathWorkBudget::default(),
            base64: Base64WorkBudget::default(),
            c14n: C14nOutputBudget::default(),
            node_filter: NodeFilterWorkBudget {
                remaining: Cell::new(limit),
                maximum: limit,
            },
            node_set_materialization: NodeSetMaterializationBudget::default(),
            xml_base_resolution: XmlBaseResolutionBudget::default(),
            xml_parse_work: XmlParseWorkBudget::from_resources(
                &crate::policy::ResourcePolicy::default(),
            ),
            xml_parse_settings: DocumentParseSettings::default(),
            state: TransformChainState::default(),
            opc_workspace: relationship::WorkspaceBudget::default(),
            digest_memory: super::digest::digest_memory(),
            streaming: StreamingWork::default(),
            #[cfg(feature = "xslt")]
            xslt: Rc::default(),
        }
    }

    pub(crate) fn with_node_set_materialization_limit(limit: usize) -> Self {
        Self {
            xpath: XPathWorkBudget::default(),
            base64: Base64WorkBudget::default(),
            c14n: C14nOutputBudget::default(),
            node_filter: NodeFilterWorkBudget::default(),
            node_set_materialization: NodeSetMaterializationBudget::with_limit(limit),
            opc_workspace: relationship::WorkspaceBudget::default(),
            xml_base_resolution: XmlBaseResolutionBudget::default(),
            xml_parse_work: XmlParseWorkBudget::from_resources(
                &crate::policy::ResourcePolicy::default(),
            ),
            xml_parse_settings: DocumentParseSettings::default(),
            state: TransformChainState::default(),
            digest_memory: super::digest::digest_memory(),
            streaming: StreamingWork::default(),
            #[cfg(feature = "xslt")]
            xslt: Rc::default(),
        }
    }

    pub(crate) fn with_c14n_limit(max_bytes: usize) -> Self {
        Self {
            c14n: C14nOutputBudget::with_limit(max_bytes),
            ..Self::default()
        }
    }
}

impl TransformExecutionBudget {
    pub(crate) fn from_resources(resources: &crate::policy::ResourcePolicy) -> Self {
        Self {
            xpath: XPathWorkBudget::with_limits(resources),
            base64: Base64WorkBudget {
                input: ByteBudget::new(resources.max_base64_transform_input_bytes),
                output: ByteBudget::new(resources.max_base64_transform_output_bytes),
                streaming: StreamingWork::default(),
            },
            c14n: C14nOutputBudget::with_limit(resources.effective_canonicalized_bytes()),
            node_filter: NodeFilterWorkBudget {
                remaining: Cell::new(resources.max_node_set_filter_work),
                maximum: resources.max_node_set_filter_work,
            },
            node_set_materialization: NodeSetMaterializationBudget::with_limits(
                resources.max_node_set_entries,
                resources.max_node_set_owned_string_bytes,
                resources.max_node_set_cumulative_owned_string_bytes,
            ),
            xml_base_resolution: XmlBaseResolutionBudget::with_limits(
                resources.effective_xml_base_components(),
                resources.effective_xml_base_resolution_bytes(),
            ),
            xml_parse_work: XmlParseWorkBudget::from_resources(resources),
            xml_parse_settings: DocumentParseSettings::for_transform_output(resources),
            state: TransformChainState::default(),
            opc_workspace: relationship::WorkspaceBudget::new(resources.max_opc_workspace_bytes)
                .with_depth(resources.max_relationship_depth),
            digest_memory: super::digest::digest_memory(),
            streaming: StreamingWork::default(),
            #[cfg(feature = "xslt")]
            xslt: Rc::new(xslt::Allowance::new(resources)),
        }
    }

    /// Charges the canonical octets a streaming operation passes on. They are
    /// kept nowhere, so the bound on canonical data does not apply.
    #[cfg(feature = "xml-backend-xmloxide")]
    pub(crate) fn charge_streamed_c14n(&self, bytes: usize) -> Result<(), TransformError> {
        self.streaming.charge(bytes).map_err(TransformError::from)
    }

    /// Why canonicalization that charges this budget stopped with `error`.
    #[cfg(feature = "xml-backend-xmloxide")]
    pub(crate) fn c14n_refusal(&self, error: c14n::C14nError) -> TransformError {
        map_c14n_limit_error(error, &self.c14n)
    }

    /// Charges `total` for the work this budget admits as well.
    #[cfg(feature = "xml-backend-xmloxide")]
    pub(crate) fn within_streaming(self, total: &StreamingWork) -> Self {
        Self {
            c14n: C14nOutputBudget {
                streaming: total.clone(),
                ..self.c14n
            },
            base64: Base64WorkBudget {
                streaming: total.clone(),
                ..self.base64
            },
            xml_parse_work: self.xml_parse_work.within_streaming(total.clone()),
            streaming: total.clone(),
            ..self
        }
    }

    pub(crate) fn with_xml_backend(mut self, backend: crate::XmlBackend) -> Self {
        self.xml_parse_settings = self.xml_parse_settings.with_backend(backend);
        self
    }

    pub(crate) fn charge_c14n_output(&self, bytes: usize) -> Result<(), TransformError> {
        self.c14n.charge(bytes).map_err(TransformError::from)
    }

    pub(crate) fn charge_c14n_output_policy(
        &self,
        bytes: usize,
    ) -> Result<(), crate::policy::PolicyViolation> {
        self.c14n.charge(bytes)
    }

    pub(crate) fn remaining_c14n_output(&self) -> usize {
        self.c14n.remaining()
    }

    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn c14n_output_limit(&self) -> usize {
        self.c14n.max_bytes
    }

    /// Charge encoded bytes a streamed Base64 transform accepts, against the
    /// same operation allowance as resident Base64 input.
    pub(crate) fn charge_base64_input(&self, bytes: usize) -> Result<(), TransformError> {
        self.base64.charge_input(bytes)
    }

    /// Charge decoded bytes a streamed Base64 transform emits, against the
    /// same operation allowance as resident Base64 output.
    pub(crate) fn charge_base64_output(&self, bytes: usize) -> Result<(), TransformError> {
        self.base64.charge_output(bytes)
    }

    pub(crate) fn node_set_materialization(&self) -> &NodeSetMaterializationBudget {
        &self.node_set_materialization
    }

    pub(crate) fn xml_base_resolution(&self) -> &XmlBaseResolutionBudget {
        &self.xml_base_resolution
    }

    /// What the stylesheets run within this budget spent, which a decryption
    /// reports for its references.
    #[cfg(all(feature = "xslt", any(feature = "xmlenc", test)))]
    pub(crate) fn xslt_spent(&self) -> XsltUsage {
        self.xslt.spent()
    }

    /// Starts the stylesheets' allowance from what an earlier part of the
    /// operation spent, kind by kind.
    #[cfg(feature = "xslt")]
    pub(crate) fn resume_xslt(
        &self,
        spent: &XsltUsage,
    ) -> Result<(), crate::policy::PolicyViolation> {
        self.xslt.resume(spent)
    }

    pub(crate) fn xml_parse_work(&self) -> &XmlParseWorkBudget {
        &self.xml_parse_work
    }

    pub(crate) fn charge_xpath_work(&self, work: usize) -> Result<(), TransformError> {
        self.xpath.charge(work)
    }

    pub(crate) fn validate_xpath_context_evaluations(
        &self,
        actual: usize,
    ) -> Result<(), TransformError> {
        self.xpath.validate_context_evaluations(actual)
    }

    pub(crate) fn charge_node_filter_work(&self, nodes: usize) -> Result<(), TransformError> {
        self.node_filter.charge(nodes)
    }
}

impl<'r> TransformOptions<'r> {
    pub(crate) fn id_attributes(
        mut self,
        registrations: &'r [crate::xml::IdAttributeRegistration],
    ) -> Self {
        self.id_attributes = registrations;
        self
    }
    pub(crate) fn opc_relationship_edition(
        mut self,
        edition: crate::policy::OpcRelationshipEdition,
    ) -> Self {
        self.opc_relationship_edition = edition;
        self
    }
    pub(crate) fn relationship_target_mode_semantics(
        mut self,
        semantics: crate::policy::RelationshipTargetModeSemantics,
    ) -> Self {
        self.relationship_target_mode_semantics = semantics;
        self
    }
    pub(crate) fn xslt_stylesheet_semantics(
        mut self,
        semantics: crate::policy::XsltStylesheetSemantics,
    ) -> Self {
        self.xslt_stylesheet_semantics = semantics;
        self
    }
    pub(crate) fn empty_digest_input(mut self, decision: crate::policy::EmptyDigestInput) -> Self {
        self.empty_digest_input = decision;
        self
    }
    /// Admits only what `admission` admits in a conversion decided while the
    /// chain runs, as the policy admits transforms before it runs.
    pub(crate) fn admission(mut self, admission: crate::policy::TransformAdmission<'r>) -> Self {
        self.admission = admission;
        self
    }
    /// Runs the caller transforms of the chains through `callers`.
    pub(crate) fn callers(
        mut self,
        callers: Option<&'r dyn super::caller::CallerTransforms>,
    ) -> Self {
        self.callers = CallerBinding(callers);
        self
    }
    /// Lets the chains' stylesheets read from `source` at the external
    /// locations `locations` admits, once an external-resource budget is
    /// bound with [`Self::external_resource_budget`].
    #[cfg(feature = "xslt")]
    pub(crate) fn stylesheet_resources(
        mut self,
        source: Option<&'r alloc::sync::Arc<dyn StylesheetResources>>,
        locations: super::UriTypeSet,
    ) -> Self {
        self.stylesheets.source = source;
        self.stylesheets.locations = locations;
        self
    }
    /// Charges the chains' stylesheet reads to `budget`, the operation's
    /// external-resource budget its references are read within.
    #[cfg(feature = "xslt")]
    pub(crate) fn external_resource_budget(
        mut self,
        budget: &'r super::uri::ExternalResourceBudget,
    ) -> Self {
        self.stylesheets.budget = Some(budget);
        self
    }
    /// Gives the chains' stylesheets `base`, the base URI of the document
    /// their `<Transform>` elements were retrieved in, under the
    /// specification semantics. Only a decryption retrieves documents whose
    /// transforms run in them.
    #[cfg(all(feature = "xslt", feature = "xmlenc"))]
    pub(crate) fn stylesheet_document_base(mut self, base: Option<&'r str>) -> Self {
        self.stylesheets.document_base = base;
        self
    }
    /// What the chains' stylesheets may read.
    #[cfg(feature = "xslt")]
    pub(crate) fn stylesheets(self) -> StylesheetBinding<'r> {
        self.stylesheets
    }
    /// Whether a Reference with no data is digested, for its [`DigestRequest`].
    pub(crate) fn empty_digest_decision(&self) -> crate::policy::EmptyDigestInput {
        self.empty_digest_input
    }
    /// Select the node returned by the `XPath` `here()` extension function.
    #[must_use]
    pub(crate) fn xpath_here_semantics(mut self, semantics: XPathHereSemantics) -> Self {
        self.xpath_here_semantics = semantics;
        self
    }

    /// Allow internal DTD declarations when a transform parses caller-supplied
    /// octets as XML. External entity resolution remains disabled.
    #[must_use]
    pub(crate) fn allow_internal_dtd(mut self, enabled: bool) -> Self {
        self.allow_internal_dtd = enabled;
        self
    }

    pub(crate) fn here_semantics(self) -> XPathHereSemantics {
        self.xpath_here_semantics
    }

    pub(crate) fn internal_dtd_allowed(self) -> bool {
        self.allow_internal_dtd
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct XPathHereNodes {
    specification_xpath_element: NodeId,
    xmlsec_legacy_transform_element: NodeId,
    document: XPathDocumentIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct XPathDocumentIdentity([u8; 32]);

impl XPathDocumentIdentity {
    fn from_document<D: DomStorage>(document: &Document<'_, D>) -> Self {
        #[cfg(test)]
        XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(|count| count.set(count.get() + 1));
        Self(Sha256::digest(document.input_text().as_bytes()).into())
    }
}

#[cfg(test)]
thread_local! {
    static XPATH_DOCUMENT_IDENTITY_COMPUTATIONS: Cell<usize> = const { Cell::new(0) };
    static TRANSFORM_CHAINS_STARTED: Cell<usize> = const { Cell::new(0) };
}

/// Transform chains started on this thread since the last call; tests count
/// how often signing executes Reference transforms.
#[cfg(all(test, feature = "xmldsig-sign"))]
pub(crate) fn take_transform_chains_started() -> usize {
    TRANSFORM_CHAINS_STARTED.with(|count| count.replace(0))
}

#[derive(Default)]
struct TransformChainState {
    xpath_document_identity: Cell<Option<CachedXPathDocumentIdentity>>,
}

#[derive(Clone, Copy)]
struct CachedXPathDocumentIdentity {
    document: *const (),
    identity: XPathDocumentIdentity,
}

impl TransformChainState {
    fn begin_chain(&self) {
        #[cfg(test)]
        TRANSFORM_CHAINS_STARTED.with(|count| count.set(count.get() + 1));
        // Document pointer identity is valid only while one transform chain
        // keeps that parsed document alive. Never carry it into a later chain,
        // where allocator address reuse could alias unrelated XML.
        self.xpath_document_identity.set(None);
    }

    fn xpath_document_identity<D: DomStorage>(
        &self,
        document: &Document<'_, D>,
    ) -> XPathDocumentIdentity {
        let document_key = core::ptr::from_ref(document).cast::<()>();
        if let Some(cached) = self.xpath_document_identity.get()
            && cached.document == document_key
        {
            return cached.identity;
        }
        let identity = XPathDocumentIdentity::from_document(document);
        self.xpath_document_identity
            .set(Some(CachedXPathDocumentIdentity {
                document: document_key,
                identity,
            }));
        identity
    }

    fn document_reparsed(&self) {
        self.xpath_document_identity.set(None);
    }
}

struct TransformExecutionContext<'a, S: Scratch = Native> {
    /// The document the chain was read from, which holds its `<Transform>`
    /// elements.
    document: Option<&'a Document<'a>>,
    scratch: &'a S,
    options: TransformOptions<'a>,
    budget: &'a TransformExecutionBudget,
    state: &'a TransformChainState,
    xml_parse: &'a XmlParseWorkBudget,
    // Original XML context survives loss/remapping of the Signature in a
    // later parsed transform result; absence in those two trees is not equal.
    source_has_signature: bool,
    /// The external resource whose parse a fragment chain runs on, as the
    /// address of that parsed document and the resource's URI: its nodes
    /// have that URI as their base (XML Base section 4.2).
    #[cfg_attr(
        not(feature = "xslt"),
        expect(dead_code, reason = "only an XSLT step reads a node set's base")
    )]
    resource_base: Option<(usize, &'a str)>,
}

impl<S: Scratch> TransformExecutionContext<'_, S> {
    /// This context for the chain over `document`, a parse of the external
    /// resource `uri`, whose nodes have that URI as their base (XML Base
    /// section 4.2); a parse of octets a transform produced has none.
    fn over_parse<'b, D>(
        &'b self,
        document: &D,
        uri: Option<&'b str>,
    ) -> TransformExecutionContext<'b, S> {
        TransformExecutionContext {
            document: self.document,
            scratch: self.scratch,
            options: self.options,
            budget: self.budget,
            state: self.state,
            xml_parse: self.xml_parse,
            source_has_signature: self.source_has_signature,
            resource_base: uri.map(|uri| (core::ptr::from_ref(document).addr(), uri)),
        }
    }
}

/// An `XPath` 1.0 expression and the namespace bindings in scope where it was declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XPathExpression {
    expression: String,
    namespaces: BTreeMap<String, String>,
    here_nodes: Option<XPathHereNodes>,
}

impl XPathExpression {
    /// Create an expression for signature-template generation.
    pub fn new(expression: impl Into<String>) -> Self {
        Self {
            expression: expression.into(),
            namespaces: BTreeMap::new(),
            here_nodes: None,
        }
    }

    /// Bind a prefix used by this `XPath` expression.
    #[must_use]
    pub fn with_namespace(mut self, prefix: impl Into<String>, uri: impl Into<String>) -> Self {
        self.namespaces.insert(prefix.into(), uri.into());
        self
    }

    /// `XPath` source text.
    #[must_use]
    pub fn expression(&self) -> &str {
        &self.expression
    }

    /// Namespace prefix bindings used during evaluation.
    #[must_use]
    pub fn namespaces(&self) -> &BTreeMap<String, String> {
        &self.namespaces
    }

    pub(crate) fn here_context_node(&self, semantics: XPathHereSemantics) -> Option<NodeId> {
        self.here_nodes.map(|nodes| match semantics {
            XPathHereSemantics::Specification => nodes.specification_xpath_element,
            XPathHereSemantics::XmlSecLegacy => nodes.xmlsec_legacy_transform_element,
        })
    }

    fn parsed_document_identity(&self) -> Option<XPathDocumentIdentity> {
        self.here_nodes.map(|nodes| nodes.document)
    }
}

/// Set operation applied by one `XPath` Filter 2.0 step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XPathFilterOperation {
    /// Keep only nodes in the selected subtrees.
    Intersect,
    /// Remove nodes in the selected subtrees.
    Subtract,
    /// Add nodes in the selected subtrees.
    Union,
}

impl XPathFilterOperation {
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Intersect => "intersect",
            Self::Subtract => "subtract",
            Self::Union => "union",
        }
    }
}

/// One expression and set operation in an `XPath` Filter 2.0 transform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XPathFilter {
    operation: XPathFilterOperation,
    xpath: XPathExpression,
}

impl XPathFilter {
    /// Create a Filter 2.0 step.
    #[must_use]
    pub fn new(operation: XPathFilterOperation, xpath: XPathExpression) -> Self {
        Self { operation, xpath }
    }

    /// Operation applied to the subtree-expanded expression result.
    #[must_use]
    pub fn operation(&self) -> XPathFilterOperation {
        self.operation
    }

    /// `XPath` expression evaluated by this step.
    #[must_use]
    pub fn xpath(&self) -> &XPathExpression {
        &self.xpath
    }
}

/// A single transform in the pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Transform {
    /// Enveloped signature: removes the `<Signature>` element subtree
    /// that contains the `<Reference>` being processed.
    ///
    /// Input: `NodeSet` → Output: `NodeSet`
    Enveloped,

    /// Narrow `XPath` compatibility form used by some donor vectors:
    /// `not(ancestor-or-self::dsig:Signature)`.
    ///
    /// Unlike `Enveloped`, this excludes every `ds:Signature` subtree in the
    /// current document, not only the containing signature.
    XpathExcludeAllSignatures,

    /// General `XMLDSig` `XPath` 1.0 node filter.
    XPath(XPathExpression),

    /// `XPath` Filter 2.0 ordered subtree set operations.
    XPathFilter2(Vec<XPathFilter>),

    /// XML Canonicalization (any supported variant).
    ///
    /// Input: `NodeSet` → Output: `Binary`
    C14n(C14nAlgorithm),

    /// Decode base64 text into the octets consumed by the next transform or digest.
    ///
    /// Node-set input is converted by concatenating included text nodes in
    /// document order, as required by `XMLDSig` section 6.6.2. Binary input is
    /// decoded directly.
    ///
    /// Input: `NodeSet` or `Binary` → Output: `Binary`
    Base64Decode,

    /// Normalize an OPC Relationships part before explicit canonicalization.
    /// This is a reusable algorithm, not validation of an OPC package signature:
    /// Manifest-only placement and per-package part uniqueness belong to that
    /// protocol's validator, not generic `SignedInfo` or `CipherReference` execution.
    /// Both editions require inclusive C14N 1.0, with or without comments.
    /// Selection semantics come from the operation's typed `TransformPolicy`.
    Relationship(Vec<RelationshipSelector>),

    /// Apply an XSLT 1.0 stylesheet to the octets of its input.
    ///
    /// Node-set input is first converted by inclusive C14N 1.0, as for any
    /// octet-consuming transform. The output is the serialized result tree.
    /// The core opens no file or URL itself: the stylesheet reads an external
    /// resource (`xsl:import`, `xsl:include`, `document()`) only at a location
    /// [`UriPolicy::stylesheet_resources`](crate::policy::UriPolicy::stylesheet_resources)
    /// admits and only from the [`StylesheetResources`] source the request
    /// supplies, within its external-resource limits. Every execution in an
    /// operation shares the XSLT limits of its `ResourcePolicy`.
    ///
    /// Input: `NodeSet` or `Binary` → Output: `Binary`
    #[cfg(feature = "xslt")]
    Xslt(XsltStylesheet),

    /// A step the operation's caller implements
    /// ([`crate::xmldsig::caller::CallerTransforms`]), read from a document.
    Caller(CallerTransformStep),
}

/// A caller transform read from a `<Transform>` element: its algorithm, the
/// element holding its parameters and what it consumes and produces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerTransformStep {
    algorithm: String,
    transform: NodeId,
    shape: super::caller::CallerTransformShape,
}

impl CallerTransformStep {
    /// The step's algorithm URI.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// What the step consumes and produces.
    #[must_use]
    pub const fn shape(&self) -> super::caller::CallerTransformShape {
        self.shape
    }

    pub(crate) fn view(&self) -> parameters::CallerStep<'_> {
        parameters::CallerStep {
            algorithm: &self.algorithm,
            transform: self.transform,
            shape: self.shape,
        }
    }
}

impl Transform {
    pub(crate) fn algorithm_uri(&self) -> &str {
        Instruction::algorithm_uri(self)
    }
}

/// Apply a single transform to the pipeline data.
///
/// `signature_node` is the `<Signature>` element that contains the
/// `<Reference>` being processed. It is used by the enveloped transform
/// to know which signature subtree to exclude. The node must belong to the
/// same document as the `NodeSet` in `input`; a cross-document mismatch
/// returns [`TransformError::CrossDocumentSignatureNode`].
#[cfg(test)]
pub(crate) fn apply_transform<'a>(
    signature_node: Node<'a, 'a>,
    transform: &Transform,
    input: TransformData<'a>,
) -> Result<TransformData<'a>, TransformError> {
    let budget = TransformExecutionBudget::default();
    let state = TransformChainState::default();
    apply_transform_with_options_and_state(
        signature_node,
        transform,
        input,
        TransformOptions::default(),
        &budget,
        &state,
        &budget.xml_parse_work,
    )
}

#[cfg(test)]
pub(super) fn apply_transform_with_options<'s, 'd>(
    signature_node: Node<'s, 's>,
    transform: &Transform,
    input: TransformData<'d>,
    options: TransformOptions<'_>,
    budget: &TransformExecutionBudget,
) -> Result<TransformData<'d>, TransformError> {
    let state = TransformChainState::default();
    apply_transform_with_options_and_state(
        signature_node,
        transform,
        input,
        options,
        budget,
        &state,
        &budget.xml_parse_work,
    )
}

#[cfg(test)]
fn apply_transform_with_options_and_state<'s, 'd>(
    signature_node: Node<'s, 's>,
    transform: &Transform,
    input: TransformData<'d>,
    options: TransformOptions<'_>,
    budget: &TransformExecutionBudget,
    state: &TransformChainState,
    xml_parse: &XmlParseWorkBudget,
) -> Result<TransformData<'d>, TransformError> {
    let context = TransformExecutionContext {
        document: Some(signature_node.document()),
        scratch: &Native,
        options,
        budget,
        state,
        xml_parse,
        source_has_signature: true,
        resource_base: None,
    };
    apply_transform_with_context(signature_node, transform, input.into(), None, &context)
        .map(ExecutionData::into_native)
}

/// Execute an OPC Relationship transform over octets, rendering a node-set
/// input with implicit inclusive C14N first.
#[expect(
    clippy::expect_used,
    reason = "execution data without bytes holds nodes, and the implicit C14N URI is a known constant"
)]
fn apply_relationship_transform<'d, S: TransformScratch, D: DomStorage>(
    selectors: &[impl parameters::Selector],
    input: &ExecutionData<'d, S, D>,
    context: &TransformExecutionContext<'_, S>,
) -> Result<ExecutionData<'d, S, D>, TransformError> {
    let budget = context.budget;
    let xml_parse = context.xml_parse;
    let historical = context.options.opc_relationship_edition
        == crate::policy::OpcRelationshipEdition::XmlSecHistorical;
    // The historical output is canonical output (`still_running`), which its
    // writer charges to the canonicalization limit byte by byte; marked so,
    // keeping it for the caller charges nothing more.
    let canonical = ExecutionData::<'d, S, D>::Canonical;
    // libxmlsec1's historical output serializes the whole document as it
    // was written, so a node set reaches it unconverted and only as a whole
    // document, the one shape libxmlsec1 accepts.
    if historical && let Some(nodes) = input.nodes() {
        if !nodes.is_whole_document() {
            return Err(TransformError::Relationship(
                "the historical relationship output takes the whole document",
            ));
        }
        return relationship::normalize_historical_in(
            nodes.document(),
            selectors,
            budget,
            context.scratch,
        )
        .map(canonical);
    }
    let collected;
    let bytes = if let Some(bytes) = input.binary() {
        bytes
    } else {
        let nodes = input.nodes().expect("nodes or bytes");
        let algorithm = C14nAlgorithm::from_uri(DEFAULT_IMPLICIT_C14N_URI).expect("constant URI");
        let (bytes, _) = c14n::canonicalize_buffer_in(
            nodes.document(),
            nodes,
            (&algorithm, None),
            None,
            budget.c14n.remaining(),
            budget.xml_base_resolution(),
            context.scratch,
        )
        .map_err(|error| map_c14n_limit_error(error, &budget.c14n))?;
        budget.c14n.charge(bytes.len())?;
        collected = bytes;
        &collected
    };
    check_xml_octets(bytes, budget.xml_parse_settings)?;
    xml_parse.charge_policy(bytes.len())?;
    // Part 2:2012 §9.1.4 / 2021 §6.2.5 constrains Relationships XML
    // independently of generic XML policy, including declaration labels.
    // https://ecma-international.org/publications-and-standards/standards/ecma-376/
    let decoder = context.scratch.decoder();
    let xml = crate::xml_input_shared::decode_xml_in(
        bytes,
        budget.xml_parse_settings.max_bytes,
        |physical, declaration| {
            if !physical.eq_ignore_ascii_case("UTF-8")
                && !physical.eq_ignore_ascii_case("UTF-16LE")
                && !physical.eq_ignore_ascii_case("UTF-16BE")
            {
                return Err(
                    decoder.label_error(crate::xml_input_shared::LabelError::Forbidden, physical)
                );
            }
            if let Some(label) = declaration
                && !label.eq_ignore_ascii_case("UTF-8")
                && !label.eq_ignore_ascii_case("UTF-16")
            {
                return Err(
                    decoder.label_error(crate::xml_input_shared::LabelError::Forbidden, label)
                );
            }
            Ok(())
        },
        &decoder,
    )
    .map_err(S::decode_error)?;
    let settings = DocumentParseSettings {
        allow_dtd: false,
        ..budget.xml_parse_settings
    };
    let document = context
        .scratch
        .parse_xml(xml.as_ref(), settings, xml_parse)?;
    context.state.document_reparsed();
    if historical {
        return relationship::normalize_historical_in(
            &document,
            selectors,
            budget,
            context.scratch,
        )
        .map(canonical);
    }
    relationship::normalize_in(
        &document,
        selectors,
        relationship::Reading {
            edition: context.options.opc_relationship_edition,
            target_mode: context.options.relationship_target_mode_semantics,
        },
        budget,
        context.scratch,
    )
    .map(ExecutionData::Accounted)
}

/// Execute an XSLT transform over octets, rendering a node-set input with
/// inclusive C14N 1.0 first.
#[cfg(feature = "xslt")]
fn apply_xslt_transform<'d, S: TransformScratch, D: DomStorage>(
    stylesheet: &xslt::XsltParameter<'_>,
    input: &ExecutionData<'d, S, D>,
    context: &TransformExecutionContext<'_, S>,
) -> Result<ExecutionData<'d, S, D>, TransformError> {
    // A slice does not imply borrowed storage: earlier transforms can
    // own its allocation, which remains live throughout this XSLT step.
    let octets = |bytes, storage, base_uri| xslt::Input::Octets {
        bytes,
        storage,
        base_uri,
    };
    let input = match input {
        ExecutionData::NativeBinary(bytes) => octets(bytes, bytes.capacity(), None),
        ExecutionData::Accounted(bytes) | ExecutionData::Canonical(bytes) => {
            octets(bytes, bytes.capacity(), None)
        }
        ExecutionData::BorrowedBinary(bytes) => octets(bytes, 0, None),
        ExecutionData::Resource { bytes, uri } => octets(bytes, 0, Some(*uri)),
        ExecutionData::ResourceFragment { .. } => return Err(unparsed_resource_fragment()),
        // XMLDSig 1.1 section 6.6.5 consumes octets; section 4.4.3.2 converts a
        // node-set input with inclusive C14N 1.0 first.
        // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-XSLT
        ExecutionData::Nodes(nodes) => xslt::Input::Nodes {
            document: nodes.document(),
            visibility: nodes,
            // The nodes of a parsed external resource have its URI as their
            // base, and those of the document the chain was read from have
            // that document's, when it was retrieved (XML Base section 4.2);
            // any other node set has none.
            base_uri: {
                let selected = core::ptr::from_ref(nodes.document()).addr();
                context
                    .resource_base
                    .filter(|(document, _)| *document == selected)
                    .map(|(_, uri)| uri)
                    .or_else(|| {
                        context
                            .document
                            .filter(|document| core::ptr::from_ref(*document).addr() == selected)
                            .and(context.options.stylesheets().document_base)
                    })
            },
        },
    };
    xslt::execute(
        *stylesheet,
        input,
        context.options.xslt_stylesheet_semantics,
        context.options.internal_dtd_allowed(),
        context.options.stylesheets(),
        context.budget,
        context.xml_parse,
        context.scratch,
    )
}

/// Run the caller's transform of `step` over `input`: the input converted to
/// what the step consumes, its output charged as a built-in step's is. A node
/// set it gives lands on `caller_tree`, the operation's document, which an
/// earlier step giving octets does not take away; without one, on the
/// document of `input`.
#[expect(
    clippy::expect_used,
    reason = "the implicit C14N URI is a known constant"
)]
fn apply_caller_transform<'d, S: TransformScratch, D: DomStorage>(
    step: parameters::CallerStep<'_>,
    input: &ExecutionData<'d, S, D>,
    caller_tree: Option<&Projection<'d, S::NodeKeys, D>>,
    context: &TransformExecutionContext<'_, S>,
) -> Result<ExecutionData<'d, S, D>, TransformError> {
    let unavailable = || TransformError::CallerUnavailable {
        algorithm: step.algorithm.to_owned(),
    };
    let callers = context.options.callers.0.ok_or_else(unavailable)?;
    let element = context
        .document
        .and_then(|document| document.get_node(step.transform))
        .ok_or_else(unavailable)?;
    let transform = callers
        .resolve(step.algorithm, &CallerElement { node: element })
        .ok_or_else(unavailable)?;
    let budget = context.budget;
    let node_set_unavailable = || TransformError::CallerNodeSetUnavailable {
        algorithm: step.algorithm.to_owned(),
    };
    match step.shape.input {
        // A node set crosses as the caller's own nodes, which only a
        // tree-backed document has; octets are never parsed for it, since
        // the nodes of a parse would be no node of the caller's tree.
        CallerDataKind::NodeSet => {
            #[cfg(feature = "external-tree")]
            {
                // Decided by the document, not by the members: an empty set
                // of a parsed document names no caller node either.
                let nodes = input
                    .nodes()
                    .filter(|nodes| names_caller_nodes(nodes.document().root()))
                    .ok_or_else(node_set_unavailable)?;
                let selected =
                    caller_nodes::selected_nodes(nodes, &budget.node_filter, context.scratch)
                        .map_err(|error| {
                            if matches!(error, TransformError::CrossDocumentNodeSetInput) {
                                node_set_unavailable()
                            } else {
                                error
                            }
                        })?;
                caller_node_step(step, transform, nodes, &selected, (budget, context.scratch))
            }
            #[cfg(not(feature = "external-tree"))]
            Err(node_set_unavailable())
        }
        // A step taking both receives a node set as it is, as libxmlsec1
        // pushes it, when the document has the caller's nodes to name.
        #[cfg(feature = "external-tree")]
        // The document decides it, before the chain runs, so the audit names
        // the conversion exactly when it runs: in a document naming the
        // caller's nodes, a member without one is refused, not converted.
        CallerDataKind::Either
            if let Some(nodes) = input.nodes()
                && names_caller_nodes(nodes.document().root()) =>
        {
            let selected =
                caller_nodes::selected_nodes(nodes, &budget.node_filter, context.scratch).map_err(
                    |error| {
                        if matches!(error, TransformError::CrossDocumentNodeSetInput) {
                            node_set_unavailable()
                        } else {
                            error
                        }
                    },
                )?;
            caller_node_step(step, transform, nodes, &selected, (budget, context.scratch))
        }
        CallerDataKind::Octets | CallerDataKind::Either => {
            let canonical;
            let bytes = if let Some(bytes) = input.binary() {
                bytes
            } else {
                // XMLDSig 1.1 section 4.4.3.2: a node set reaches an octet
                // consumer as its inclusive C14N 1.0.
                // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-ReferenceProcessingModel
                let nodes = input.nodes().ok_or_else(unavailable)?;
                // A step taking octets needs the conversion before the chain
                // runs, where the policy admits it; one taking either needs
                // it only for a document without the caller's nodes, known
                // now.
                if step.shape.input == CallerDataKind::Either
                    && !context.options.admission.admits(DEFAULT_IMPLICIT_C14N_URI)
                {
                    return Err(crate::policy::PolicyViolation::Algorithm {
                        operation: "transform",
                        algorithm: DEFAULT_IMPLICIT_C14N_URI.to_owned(),
                    }
                    .into());
                }
                let algorithm =
                    C14nAlgorithm::from_uri(DEFAULT_IMPLICIT_C14N_URI).expect("constant C14N URI");
                // The conversion is the core's own work: a replay's account
                // pays for it, as for a built-in canonicalization.
                let (output, _) = c14n::canonicalize_buffer_in(
                    nodes.document(),
                    nodes,
                    (&algorithm, None),
                    None,
                    budget.c14n.remaining(),
                    budget.xml_base_resolution(),
                    context.scratch,
                )
                .map_err(|error| map_c14n_limit_error(error, &budget.c14n))?;
                budget.c14n.charge(output.len())?;
                canonical = output;
                &canonical
            };
            let output = run_caller(step, transform, CallerInput::Octets(bytes), budget)?;
            let tree = caller_tree.or_else(|| input.nodes());
            caller_output(step, output, (tree, context.scratch), budget)
        }
    }
}

/// The operation's failure for a caller step's `error`: a step that ran out
/// of its allowance spent the budget the allowance came from, so the
/// operation fails with that budget's resource limit, as a built-in step's
/// would; any other failure is the caller's own.
fn caller_failure(
    error: super::caller::CallerTransformError,
    budget: &TransformExecutionBudget,
) -> TransformError {
    use super::caller::CallerLimit;
    use crate::policy::resource_name::{
        CANONICALIZED_BYTES, NODE_SET_ENTRIES, NODE_SET_FILTER_WORK,
    };
    // The step spent what remained of a cumulative budget, which is
    // exhausted as a built-in step's overrun exhausts it, so a later
    // Reference of the request cannot spend the same remainder again. The
    // node allowance bounds one node set, not the request.
    let (resource, maximum) = match error.exceeded {
        Some(CallerLimit::Octets) => {
            budget.c14n.exhaust();
            (CANONICALIZED_BYTES, budget.c14n.max_bytes)
        }
        Some(CallerLimit::NodeTests) => {
            budget.node_filter.remaining.set(0);
            (NODE_SET_FILTER_WORK, budget.node_filter.maximum)
        }
        Some(CallerLimit::Nodes) => (
            NODE_SET_ENTRIES,
            budget.node_set_materialization.max_entries(),
        ),
        None => return TransformError::Caller(error),
    };
    // One unit past what remained is past the maximum; a reported count,
    // never used to size or index anything.
    transform_resource_limit(resource, maximum, maximum.saturating_add(1))
}

/// What a caller step gives for `input`, run within what the operation's
/// budgets still allow. The membership tests the step reports spent are the
/// operation's node-set filter work, charged whether it completed or not, so
/// a later Reference of the request cannot spend them again.
fn run_caller<'a>(
    step: parameters::CallerStep<'_>,
    transform: &dyn super::caller::CallerTransform,
    input: CallerInput<'_, 'a>,
    budget: &TransformExecutionBudget,
) -> Result<CallerData<'a>, TransformError> {
    let mut allowance = caller_allowance(budget);
    let given = allowance.node_tests;
    let output = transform.execute(input, &mut allowance);
    let Some(spent) = given.checked_sub(allowance.node_tests) else {
        // The step's own account, which cannot add to what it was given.
        return Err(TransformError::Caller(
            super::caller::CallerTransformError {
                algorithm: step.algorithm.to_owned(),
                reason: "the step reported more membership tests than it was given".into(),
                exceeded: None,
            },
        ));
    };
    budget.node_filter.charge(spent)?;
    output.map_err(|error| caller_failure(error, budget))
}

/// What a caller step may still produce.
fn caller_allowance(budget: &TransformExecutionBudget) -> CallerAllowance {
    CallerAllowance {
        octets: budget.c14n.remaining(),
        nodes: budget.node_set_materialization.max_entries(),
        node_tests: budget.node_filter.remaining.get(),
    }
}

/// Run a caller step over the caller's tree nodes `selected` of `nodes`.
#[cfg(feature = "external-tree")]
fn caller_node_step<'d, S: TransformScratch, D: DomStorage>(
    step: parameters::CallerStep<'_>,
    transform: &dyn super::caller::CallerTransform,
    nodes: &Projection<'d, S::NodeKeys, D>,
    selected: &[super::select::SelectedNode<'_>],
    (budget, scratch): (&TransformExecutionBudget, &S),
) -> Result<ExecutionData<'d, S, D>, TransformError> {
    let output = run_caller(step, transform, CallerInput::NodeSet(selected), budget)?;
    caller_output(step, output, (Some(nodes), scratch), budget)
}

/// The chain data of a caller step's `output`, charged as a built-in step's
/// output is: octets to the canonicalized bytes and held in `scratch`, so a
/// query's memory account admits them; a node set lands on the document of
/// `nodes`.
fn caller_output<'d, S: TransformScratch, D: DomStorage>(
    step: parameters::CallerStep<'_>,
    output: CallerData<'_>,
    (nodes, scratch): (Option<&Projection<'d, S::NodeKeys, D>>, &S),
    budget: &TransformExecutionBudget,
) -> Result<ExecutionData<'d, S, D>, TransformError> {
    let shape = || TransformError::CallerShape {
        algorithm: step.algorithm.to_owned(),
    };
    // Only a node set lands on a document, which needs the external tree.
    #[cfg(not(feature = "external-tree"))]
    let _ = nodes;
    match output {
        CallerData::Octets(bytes) if step.shape.output == CallerDataKind::Octets => {
            budget.c14n.charge(bytes.len())?;
            Ok(ExecutionData::Canonical(scratch.adopt_bytes(bytes)?))
        }
        #[cfg(feature = "external-tree")]
        CallerData::NodeSet(selected) if step.shape.output == CallerDataKind::NodeSet => {
            // A set of the caller's nodes lands only on a document naming
            // them; on any other, none of its nodes could be found.
            let nodes = nodes
                .filter(|nodes| names_caller_nodes(nodes.document().root()))
                .ok_or_else(|| TransformError::CallerNodeSetUnavailable {
                    algorithm: step.algorithm.to_owned(),
                })?;
            Ok(ExecutionData::Nodes(caller_nodes::projection_of(
                nodes,
                &*selected,
                (&budget.node_set_materialization, &budget.node_filter),
            )?))
        }
        _ => Err(shape()),
    }
}

/// Remove every `XMLDSig` `Signature` subtree from `nodes`.
///
/// This is an optimized execution of a concrete wire-level `XPath`
/// expression. Optimization may avoid SXD, but it must retain the
/// expression's policy accounting for every input context and the node-set
/// filtering pass.
fn exclude_signatures<'d, S: TransformScratch, D: DomStorage>(
    mut nodes: Projection<'d, S::NodeKeys, D>,
    context: &TransformExecutionContext<'_, S>,
) -> Result<Projection<'d, S::NodeKeys, D>, TransformError> {
    let budget = context.budget;
    let doc = nodes.document();
    budget.xpath.validate_context_evaluations(nodes.len())?;
    let source_nodes = doc.descendants().len();
    budget.xpath.charge(source_nodes)?;
    context.scratch.charge(source_nodes)?;

    for node in doc.descendants().filter(|node| {
        node.is_element()
            && node.tag_name().name() == "Signature"
            && node.tag_name().namespace() == Some(XMLDSIG_NS)
    }) {
        budget.node_filter.charge(nodes.len())?;
        nodes.exclude_subtree(node)?;
    }
    Ok(nodes)
}

fn apply_transform_with_context<
    's,
    'd,
    S: TransformScratch,
    D: DomStorage,
    G: DomStorage,
    I: Instruction,
>(
    signature_node: Node<'s, 's, G>,
    transform: &I,
    input: ExecutionData<'d, S, D>,
    caller_tree: Option<&Projection<'d, S::NodeKeys, D>>,
    context: &TransformExecutionContext<'_, S>,
) -> Result<ExecutionData<'d, S, D>, TransformError> {
    let options = context.options;
    let budget = context.budget;
    let state = context.state;
    match transform.view() {
        InstructionView::Relationship(selectors) => {
            apply_relationship_transform(selectors, &input, context)
        }
        #[cfg(feature = "xslt")]
        InstructionView::Xslt(stylesheet) => apply_xslt_transform(&stylesheet, &input, context),
        InstructionView::Caller(step) => apply_caller_transform(step, &input, caller_tree, context),
        InstructionView::Enveloped => {
            let mut nodes = input.into_nodes()?;
            // Exclude the Signature element and all its descendants from
            // the node set. This is the core mechanism of the enveloped
            // signature transform: the digest is computed as if the
            // <Signature> were not present in the document.
            //
            // xmlsec1 equivalent:
            //   xmlSecNodeSetGetChildren(doc, signatureNode, 1, 1)  // inverted tree
            //   xmlSecNodeSetAdd(inNodes, children, Intersection)   // intersect = subtract
            if !core::ptr::eq(
                core::ptr::from_ref(signature_node.document()).cast::<()>(),
                core::ptr::from_ref(nodes.document()).cast::<()>(),
            ) {
                return Err(TransformError::CrossDocumentSignatureNode);
            }
            budget.node_filter.charge(nodes.len())?;
            let signature = nodes
                .document()
                .get_node(signature_node.id())
                .ok_or(TransformError::CrossDocumentSignatureNode)?;
            nodes.exclude_subtree(signature)?;
            Ok(ExecutionData::Nodes(nodes))
        }
        InstructionView::ExcludeSignatures => {
            exclude_signatures(input.into_nodes()?, context).map(ExecutionData::Nodes)
        }
        InstructionView::XPath(xpath) => {
            let nodes = input.into_nodes()?;
            let document_relation = xpath_document_relation(
                signature_node.document(),
                nodes.document(),
                core::iter::once(xpath),
                state,
            );
            Ok(ExecutionData::Nodes(
                super::xpath::apply_xpath_projection_with_budget(
                    nodes,
                    xpath,
                    super::xpath::XPathRequestContext::new(
                        options.here_semantics(),
                        options.id_attributes,
                    ),
                    document_relation,
                    &budget.xpath,
                    &budget.node_filter,
                    &budget.node_set_materialization,
                )?,
            ))
        }
        InstructionView::Filter2(filters) => {
            let nodes = input.into_nodes()?;
            let document_relation = xpath_document_relation(
                signature_node.document(),
                nodes.document(),
                filters.iter().map(FilterParameter::xpath),
                state,
            );
            Ok(ExecutionData::Nodes(
                super::xpath::apply_xpath_projection2_with_budget(
                    &nodes,
                    filters,
                    super::xpath::XPathRequestContext::new(
                        options.here_semantics(),
                        options.id_attributes,
                    ),
                    document_relation,
                    &budget.xpath,
                    &budget.node_filter,
                    &budget.node_set_materialization,
                )?,
            ))
        }
        InstructionView::C14n(algo, prefixes) => {
            let nodes = input.into_nodes()?;
            let (output, _) = c14n::canonicalize_buffer_in(
                nodes.document(),
                &nodes,
                (algo, prefixes),
                None,
                budget.c14n.remaining(),
                budget.xml_base_resolution(),
                context.scratch,
            )
            .map_err(|error| map_c14n_limit_error(error, &budget.c14n))?;
            budget.c14n.charge(output.len())?;
            Ok(ExecutionData::Accounted(output))
        }
        InstructionView::Base64 => {
            base64_projection(input.binary(), input.nodes(), budget, context.scratch)
                .map(ExecutionData::Accounted)
        }
    }
}

fn xpath_document_relation<'a, L: DomStorage, R: DomStorage, X: ExpressionParameter + 'a>(
    signature_document: &Document<'_, L>,
    input_document: &Document<'_, R>,
    expressions: impl IntoIterator<Item = &'a X>,
    state: &TransformChainState,
) -> XPathDocumentRelation {
    if matches!(
        XPathDocumentRelation::between(signature_document, input_document),
        XPathDocumentRelation::CrossDocument
    ) {
        return XPathDocumentRelation::CrossDocument;
    }

    let mut parsed_identities = expressions
        .into_iter()
        .filter_map(ExpressionParameter::parsed_document_identity);
    let Some(first) = parsed_identities.next() else {
        return XPathDocumentRelation::SameDocument;
    };
    let input_identity = state.xpath_document_identity(input_document);
    if first == input_identity && parsed_identities.all(|identity| identity == input_identity) {
        XPathDocumentRelation::SameDocument
    } else {
        XPathDocumentRelation::CrossDocument
    }
}

/// Retain the RFC 2045 alphabet consumed by the `XMLDSig` Base64 transform.
///
/// RFC 2045 section 6.8 requires decoders to ignore every byte outside the
/// alphabet. The raw-input budget is charged before filtering so ignored data
/// cannot be used to force unbounded scanning or allocation.
fn append_normalized_base64<S: Scratch>(
    encoded: &[u8],
    normalized: &mut S::Bytes,
    budget: &Base64WorkBudget,
    scratch: &S,
) -> Result<(), TransformError> {
    budget.charge_input(encoded.len())?;
    scratch.charge(encoded.len())?;
    let additional = encoded
        .iter()
        .filter(|byte| is_rfc2045_base64_byte(**byte))
        .count();
    normalized.reserve(additional)?;
    scratch.charge(encoded.len())?;
    normalized.append_filtered(encoded, is_rfc2045_base64_byte)?;
    Ok(())
}

fn decode_base64_transform<S: Scratch>(
    normalized: &[u8],
    budget: &Base64WorkBudget,
    scratch: &S,
) -> Result<S::Bytes, TransformError> {
    scratch.charge(normalized.len())?;
    let padding = normalized
        .iter()
        .rev()
        .take_while(|byte| **byte == b'=')
        .count();
    // RFC 4648 section 4: canonical input is whole quanta, the last carrying
    // at most two pad characters. Other input fails before any byte is written.
    let decoded_len = if normalized.len().is_multiple_of(4) {
        let symbols = normalized.len() - padding.min(2);
        symbols / 4 * 3 + symbols % 4 * 3 / 4
    } else {
        0
    };
    budget.ensure_output_capacity(decoded_len)?;

    let mut decoded = scratch.bytes();
    decoded.zeros(decoded_len)?;
    scratch.charge(normalized.len())?;
    let written = STANDARD
        .decode_slice(normalized, &mut decoded)
        .map_err(TransformError::Base64)?;
    budget.charge_output(written)?;
    decoded.truncate(written);
    Ok(decoded)
}

fn base64_projection<S: Scratch, K: super::types::projection::Keys, D: DomStorage>(
    binary: Option<&[u8]>,
    nodes: Option<&Projection<'_, K, D>>,
    budget: &TransformExecutionBudget,
    scratch: &S,
) -> Result<S::Bytes, TransformError> {
    let mut normalized = scratch.bytes();
    let mut origin = super::base64_stream::Base64Origin::default();
    for_each_base64_input(binary, nodes, scratch, |encoded| {
        origin.observe(encoded);
        append_normalized_base64(encoded, &mut normalized, &budget.base64, scratch)
    })?;
    decode_base64_transform(&normalized, &budget.base64, scratch).map_err(|error| match error {
        TransformError::Base64(error) => TransformError::Base64(origin.locate(error)),
        other => other,
    })
}

/// Visit the Base64 input in order: octets, or the selected text nodes in
/// document order (`XMLDSig` 1.1 section 6.6.2).
/// <https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-Base-64>
fn for_each_base64_input<S: Scratch, K: super::types::projection::Keys, D: DomStorage, E>(
    binary: Option<&[u8]>,
    nodes: Option<&Projection<'_, K, D>>,
    scratch: &S,
    mut visit: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), E>
where
    E: From<TransformError>,
{
    match (binary, nodes) {
        (Some(bytes), _) => visit(bytes),
        (None, Some(nodes)) => {
            for node in nodes.document().descendants() {
                scratch.charge(1).map_err(TransformError::from)?;
                let selected = nodes.contains_tree(node).map_err(TransformError::from)?;
                if selected && node.is_text() {
                    visit(node.text().unwrap_or_default().as_bytes())?;
                }
            }
            Ok(())
        }
        (None, None) => unreachable!("execution data has either nodes or bytes"),
    }
}

/// Execute a chain of transforms for a single `<Reference>`.
///
/// 1. Start with `initial_data` (from URI dereference).
/// 2. Apply each transform sequentially.
/// 3. If the result is still a `NodeSet`, apply default inclusive C14N 1.0
///    to produce bytes (per [XMLDSig §4.3.3.2](https://www.w3.org/TR/xmldsig-core1/#sec-ReferenceProcessingModel)).
///
/// Returns the final byte sequence ready for digest computation.
///
/// # Errors
///
/// Returns [`TransformError`] when a transform rejects its input, a resource
/// limit of the default verification policy is exceeded, or the transform is
/// not permitted by that policy.
pub fn execute_transforms<'a>(
    signature_node: Node<'a, 'a>,
    initial_data: TransformData<'a>,
    transforms: &[Transform],
) -> Result<Vec<u8>, TransformError> {
    execute_transforms_with_policy(
        signature_node,
        initial_data,
        transforms,
        &crate::policy::VerificationPolicy::default(),
    )
}

mod chain_policy_sealed {
    pub trait Sealed {}
}

/// An operation policy snapshot that governs a reference chain: the
/// verification policy of a verifier, the signing policy of a signer, the
/// decryption policy of a decryptor reading a `CipherReference`, each with
/// its own transform permissions, XML allowances and limits.
pub trait TransformChainPolicy: chain_policy_sealed::Sealed {
    #[doc(hidden)]
    fn validate_snapshot(&self) -> Result<(), crate::policy::PolicyViolation>;

    #[doc(hidden)]
    fn transform_policy(&self) -> &crate::policy::TransformPolicy;

    #[doc(hidden)]
    fn xml_policy(&self) -> &crate::policy::XmlInputPolicy;

    #[doc(hidden)]
    fn resources_policy(&self) -> &crate::policy::ResourcePolicy;

    #[doc(hidden)]
    fn uri_policy(&self) -> &crate::policy::UriPolicy;
}

macro_rules! impl_chain_policy {
    ($policy:ty) => {
        impl chain_policy_sealed::Sealed for $policy {}

        impl TransformChainPolicy for $policy {
            fn validate_snapshot(&self) -> Result<(), crate::policy::PolicyViolation> {
                self.validate()
            }

            fn transform_policy(&self) -> &crate::policy::TransformPolicy {
                &self.transforms
            }

            fn xml_policy(&self) -> &crate::policy::XmlInputPolicy {
                &self.xml
            }

            fn resources_policy(&self) -> &crate::policy::ResourcePolicy {
                &self.resources
            }

            fn uri_policy(&self) -> &crate::policy::UriPolicy {
                &self.uris
            }
        }
    };
}

impl_chain_policy!(crate::policy::VerificationPolicy);
impl_chain_policy!(crate::policy::SigningPolicy);
// XML Encryption 1.1 section 3.3.1: a CipherReference's Transforms are
// processed as a signature reference's are, under the decryptor's policy.
#[cfg(feature = "xmlenc")]
impl_chain_policy!(crate::policy::DecryptionPolicy);

/// Execute a standalone reference chain under a trusted operation policy
/// snapshot: a [`VerificationPolicy`](crate::policy::VerificationPolicy) for
/// a chain that verifies, a [`SigningPolicy`](crate::policy::SigningPolicy)
/// for one that signs.
///
/// Applies transform permissions, OPC edition, `XPath` semantics, XML allowances,
/// and aggregate resource limits. This does not verify a signature or resolve keys.
///
/// # Errors
///
/// Returns [`TransformError`] when `policy` is invalid, the chain is longer
/// than the policy permits, a transform is not permitted, a transform rejects
/// its input, or an aggregate resource limit is exceeded.
pub fn execute_transforms_with_policy<'a>(
    signature_node: Node<'a, 'a>,
    initial_data: TransformData<'a>,
    transforms: &[Transform],
    policy: &impl TransformChainPolicy,
) -> Result<Vec<u8>, TransformError> {
    execute_transforms_resuming(
        signature_node,
        initial_data,
        transforms,
        policy,
        &mut ChainUsage::default(),
        None,
    )
}

/// What one operation's standalone chain has spent of the allowances its
/// policy sets for the whole operation, for a caller that runs the chain in
/// several calls (one per transform object, as a C transform chain does).
///
/// Not `Clone`: its counters and its [`SuppliedReservation`] move on together,
/// and a copy would keep the counters while sharing the reservation a later
/// part releases, so resuming from it would see neither state.
///
/// ```compile_fail
/// fn copies<T: Clone>() {}
/// copies::<xml_sec::xmldsig::ChainUsage>();
/// ```
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainUsage {
    /// Octets handed to the XML parser, of `max_xml_parse_work_bytes`.
    pub xml_parse_work_bytes: usize,
    /// What the operation's stylesheets spent.
    pub xslt: XsltUsage,
    /// Octets of external resources the operation read, its stylesheets'
    /// reads included, of `max_external_resource_total_bytes`. It stops at
    /// that total: a read past it is refused, and the refusal's `actual`
    /// names the overrun, while a later part resumed from this usage still
    /// runs, without reading.
    pub external_resource_bytes: usize,
    /// The resources the caller supplied up front that the operation has not
    /// read yet: the total holds them, so a stylesheet of a later part reads
    /// within what they leave, or takes one's own room when it reads it, as
    /// it would in one call.
    pub supplied_reservation: SuppliedReservation,
    /// Octets the operation's `xml:base` resolutions produced, of
    /// `max_xml_base_resolution_bytes`.
    pub xml_base_bytes: usize,
    /// How the operation's external reads ended, in one part for every later
    /// part as in one call: an external-resource limit refusal ends every
    /// later read, a Reference's and a stylesheet's; the caller's refusal of a
    /// stylesheet's read ends the later stylesheet reads, while a Reference
    /// the policy admits is still read. A refusal of one resource (its
    /// location, or its size as XML input) ends no other read.
    pub reads_ended: ReadsEnded,
}

/// Whether an operation's external reads ended, and why: a resource limit
/// refused one, or the caller refused a stylesheet's read. Opaque: an
/// operation hands it from one part to the next in [`ChainUsage`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReadsEnded {
    /// The limit that refused a read, as `(resource, maximum, actual)`.
    pub(crate) limit: Option<(&'static str, usize, usize)>,
    /// The caller refused a stylesheet's read.
    #[cfg(feature = "xslt")]
    pub(crate) stylesheets: bool,
}

/// The reservation an operation holds for the resources the caller supplied
/// up front and the operation has not read yet. Opaque: the parts of one
/// operation share it, so a read in any part releases that resource's room
/// for all of them.
#[derive(Clone, Default)]
pub struct SuppliedReservation {
    #[cfg(feature = "std")]
    pub(crate) shared: Option<super::uri::SharedReservation>,
}

impl core::fmt::Debug for SuppliedReservation {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SuppliedReservation")
            .field("bytes", &self.bytes())
            .finish()
    }
}

impl SuppliedReservation {
    /// The reservation of an operation whose caller supplied `resources` up
    /// front, none read yet: a caller that runs the operation's chains in
    /// parts hands it to each of them in [`ChainUsage::supplied_reservation`].
    ///
    /// # Examples
    ///
    #[cfg_attr(feature = "std", doc = "```")]
    #[cfg_attr(not(feature = "std"), doc = "```ignore")]
    /// use std::collections::BTreeMap;
    /// use xml_sec::xmldsig::SuppliedReservation;
    ///
    /// let supplied = BTreeMap::from([("doc.xml".to_owned(), b"<doc/>".to_vec())]);
    /// let reservation = SuppliedReservation::reserving(&supplied);
    /// assert_eq!(reservation.bytes(), 6);
    /// // A reference of the operation read doc.xml outside its chains.
    /// reservation.release("doc.xml");
    /// assert_eq!(reservation.bytes(), 0);
    /// ```
    #[must_use]
    pub fn reserving(
        #[cfg_attr(
            not(feature = "std"),
            expect(unused_variables, reason = "an alloc-only build keeps no reservation")
        )]
        resources: &BTreeMap<String, Vec<u8>>,
    ) -> Self {
        #[cfg(feature = "std")]
        return Self {
            shared: Some(alloc::sync::Arc::new(std::sync::Mutex::new(
                super::uri::Reservation::of(resources),
            ))),
        };
        #[cfg(not(feature = "std"))]
        Self::default()
    }

    /// Releases the reservation of the supplied resource `key`, which the
    /// operation read outside its chains, the first time only.
    pub fn release(
        &self,
        #[cfg_attr(
            not(feature = "std"),
            expect(unused_variables, reason = "an alloc-only build keeps no reservation")
        )]
        key: &str,
    ) {
        #[cfg(feature = "std")]
        if let Some(shared) = &self.shared {
            super::uri::release_reserved(shared, key);
        }
    }

    /// Whether a part of the operation read the resource `key`, so its
    /// octets were charged there: a read of a part that hands its reads on
    /// to this reservation records it, a resource the reservation never held
    /// included, and so does the caller's [`Self::release`] of a read made
    /// outside the chains. An alloc-only build keeps no record.
    ///
    /// # Examples
    ///
    #[cfg_attr(feature = "std", doc = "```")]
    #[cfg_attr(not(feature = "std"), doc = "```ignore")]
    /// use std::collections::BTreeMap;
    /// use xml_sec::xmldsig::SuppliedReservation;
    ///
    /// let reservation = SuppliedReservation::reserving(&BTreeMap::new());
    /// assert!(!reservation.was_read("cipher.bin"));
    /// reservation.release("cipher.bin");
    /// assert!(reservation.was_read("cipher.bin"));
    /// ```
    #[must_use]
    pub fn was_read(
        &self,
        #[cfg_attr(
            not(feature = "std"),
            expect(unused_variables, reason = "an alloc-only build keeps no reservation")
        )]
        key: &str,
    ) -> bool {
        #[cfg(feature = "std")]
        return self
            .shared
            .as_ref()
            .is_some_and(|shared| super::uri::was_released(shared, key));
        #[cfg(not(feature = "std"))]
        false
    }

    /// The octets still reserved.
    #[must_use]
    pub fn bytes(&self) -> usize {
        #[cfg(feature = "std")]
        if let Some(shared) = &self.shared {
            return super::uri::reserved_bytes(shared);
        }
        0
    }
}

/// Two parts hold the same reservation when they share it.
impl PartialEq for SuppliedReservation {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(feature = "std")]
        return match (&self.shared, &other.shared) {
            (Some(left), Some(right)) => alloc::sync::Arc::ptr_eq(left, right),
            (left, right) => left.is_none() && right.is_none(),
        };
        #[cfg(not(feature = "std"))]
        {
            let _ = other;
            true
        }
    }
}

impl Eq for SuppliedReservation {}

impl ReadsEnded {
    /// The limit that refused one of the operation's reads, as the resource
    /// its [`PolicyViolation::ResourceLimit`](crate::policy::PolicyViolation::ResourceLimit)
    /// names and its maximum; `None` when no limit did.
    #[must_use]
    pub fn limit(&self) -> Option<(&'static str, usize)> {
        self.limit.map(|(resource, maximum, _)| (resource, maximum))
    }
}

/// What an operation's stylesheets spent: each kind of XSLT work, which
/// `max_xslt_work` bounds independently, and the serialized output, of
/// `max_xslt_output_bytes`. Opaque: an operation resumes it whole, so a
/// chain split into several calls fits the policy exactly when it fits it
/// in one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XsltUsage {
    /// One count per work kind, serialization last.
    pub(crate) work: [usize; XSLT_WORK_COUNTERS],
    pub(crate) output: usize,
}

/// The work kinds `max_xslt_work` bounds separately, serialization included.
pub(crate) const XSLT_WORK_COUNTERS: usize = 10;

impl XsltUsage {
    /// The largest amount of any one work kind, of `max_xslt_work`.
    #[must_use]
    pub fn work(&self) -> usize {
        self.work.iter().copied().max().unwrap_or(0)
    }

    /// The serialized output, of `max_xslt_output_bytes`.
    #[must_use]
    pub fn output_bytes(&self) -> usize {
        self.output
    }

    /// What an operation spent with `later`, a part that counted its own
    /// work from zero after this; `None` when a count passes the address
    /// space.
    #[must_use]
    pub fn checked_add(&self, later: &Self) -> Option<Self> {
        let mut work = [0; XSLT_WORK_COUNTERS];
        for (sum, (earlier, later)) in work.iter_mut().zip(self.work.iter().zip(&later.work)) {
            *sum = earlier.checked_add(*later)?;
        }
        Some(Self {
            work,
            output: self.output.checked_add(later.output)?,
        })
    }

    /// What was spent after `earlier`, a usage this one continued from kind
    /// by kind, so each count is at least the earlier one.
    #[cfg(all(feature = "xmlenc", feature = "xslt"))]
    pub(crate) fn since(&self, earlier: &Self) -> Self {
        let mut work = [0; XSLT_WORK_COUNTERS];
        for (part, (total, earlier)) in work.iter_mut().zip(self.work.iter().zip(&earlier.work)) {
            debug_assert!(total >= earlier, "a resumed count only grows");
            *part = total - earlier;
        }
        debug_assert!(self.output >= earlier.output, "a resumed count only grows");
        Self {
            work,
            output: self.output - earlier.output,
        }
    }
}

/// [`execute_transforms_with_policy`] for one part of an operation that has
/// already spent `spent`: the part receives only what remains of each
/// allowance, and `spent` becomes the operation's total after it, whether the
/// part succeeds or fails once it has run, so later parts of the operation
/// count what a failed one spent. The chain's stylesheets read from
/// `stylesheets` at the locations the policy's
/// [`UriPolicy::stylesheet_resources`](crate::policy::UriPolicy::stylesheet_resources)
/// admits, within what remains of the external-resource limits. An input a
/// [`UriReferenceResolver`](super::uri::UriReferenceResolver) dereferenced was
/// read by that resolver: the operation's first part starts from its
/// [`chain_usage`](super::uri::UriReferenceResolver::chain_usage), so the input
/// counts toward the aggregate limit with the stylesheets' reads.
///
/// # Errors
///
/// As [`execute_transforms_with_policy`]; a `spent` past a limit is refused
/// as that limit's [`PolicyViolation::ResourceLimit`](crate::policy::PolicyViolation::ResourceLimit),
/// and leaves `spent` as it was.
pub fn execute_transforms_resuming<'a>(
    signature_node: Node<'a, 'a>,
    initial_data: TransformData<'a>,
    transforms: &[Transform],
    policy: &impl TransformChainPolicy,
    spent: &mut ChainUsage,
    stylesheets: Option<&alloc::sync::Arc<dyn StylesheetResources>>,
) -> Result<Vec<u8>, TransformError> {
    policy.validate_snapshot()?;
    let resources = policy.resources_policy();
    if transforms.len() > resources.max_transforms_per_reference {
        return Err(transform_resource_limit(
            crate::policy::resource_name::REFERENCE_TRANSFORMS,
            resources.max_transforms_per_reference,
            transforms.len(),
        ));
    }
    let parameters = relationship::WorkspaceBudget::parameters(resources.max_opc_parameter_bytes);
    for transform in transforms {
        if let Transform::Relationship(selectors) = transform {
            relationship::validate_owned_selectors(
                selectors,
                &parameters,
                resources.max_relationship_source_ids,
            )?;
        }
    }
    validate_transform_policy(
        matches!(
            &initial_data,
            TransformData::Binary(_)
                | TransformData::BorrowedBinary(_)
                | TransformData::Resource { .. }
        ),
        transforms,
        policy.transform_policy().admission(),
        "transform execution",
    )?;
    let permissions = policy.transform_policy();
    // The part reads within what the operation's earlier parts left of the
    // external-resource total.
    #[cfg_attr(
        not(feature = "xslt"),
        expect(unused_mut, reason = "only XSLT shares a reservation")
    )]
    let mut external = super::uri::ExternalResourceBudget::with_limits(
        resources.max_external_resource_bytes,
        resources.max_external_resource_total_bytes,
    );
    if spent.external_resource_bytes > resources.max_external_resource_total_bytes {
        return Err(transform_resource_limit(
            crate::policy::resource_name::AGGREGATE_EXTERNAL_RESOURCE_BYTES,
            resources.max_external_resource_total_bytes,
            spent.external_resource_bytes,
        ));
    }
    external.charge_total(spent.external_resource_bytes);
    external.resume_ended(spent.reads_ended);
    #[cfg(feature = "xslt")]
    if let Some(shared) = &spent.supplied_reservation.shared {
        external.share_reservation(shared);
    }
    let options = TransformOptions::default()
        .opc_relationship_edition(permissions.opc_relationship_edition)
        .relationship_target_mode_semantics(permissions.relationship_target_mode_semantics)
        .xpath_here_semantics(permissions.xpath_here_semantics)
        .xslt_stylesheet_semantics(permissions.xslt_stylesheet_semantics)
        .allow_internal_dtd(policy.xml_policy().allow_internal_dtd);
    #[cfg(feature = "xslt")]
    let options = options
        .stylesheet_resources(stylesheets, policy.uri_policy().stylesheet_resources)
        .external_resource_budget(&external);
    // Without XSLT no chain reads a stylesheet resource.
    #[cfg(not(feature = "xslt"))]
    let _ = stylesheets;
    let budget = TransformExecutionBudget::from_resources(resources);
    budget
        .xml_parse_work
        .charge_policy(spent.xml_parse_work_bytes)?;
    budget
        .xml_base_resolution
        .charge_bytes(spent.xml_base_bytes)
        .map_err(super::uri::map_xml_base_resolution_error)?;
    #[cfg(feature = "xslt")]
    budget.xslt.resume(&spent.xslt)?;
    // What the part spent is the operation's whether it succeeded, failed
    // or unwound from a caller's panic the caller then catches.
    let settled = SettleChainUsage {
        spent,
        external: &external,
        budget: &budget,
    };
    let output = execute_transforms_with_options_and_budget(
        signature_node,
        initial_data,
        transforms,
        options,
        &budget,
    );
    drop(settled);
    output
}

/// Writes what a resumed part spent into the operation's usage when it is
/// dropped, on return and on unwinding alike.
struct SettleChainUsage<'a> {
    spent: &'a mut ChainUsage,
    external: &'a super::uri::ExternalResourceBudget,
    budget: &'a TransformExecutionBudget,
}

impl Drop for SettleChainUsage<'_> {
    fn drop(&mut self) {
        let (external, budget) = (self.external, self.budget);
        // The reservation the part shared stays the operation's.
        *self.spent = ChainUsage {
            xml_parse_work_bytes: budget.xml_parse_work.consumed(),
            #[cfg(feature = "xslt")]
            xslt: budget.xslt.spent(),
            #[cfg(not(feature = "xslt"))]
            xslt: self.spent.xslt,
            external_resource_bytes: external.used_total(),
            supplied_reservation: core::mem::take(&mut self.spent.supplied_reservation),
            xml_base_bytes: budget.xml_base_resolution.consumed(),
            reads_ended: external.ended(),
        };
    }
}

pub(crate) fn execute_transforms_with_options_and_budget<'a>(
    signature_node: Node<'a, 'a>,
    initial_data: TransformData<'a>,
    transforms: &[Transform],
    options: TransformOptions<'_>,
    budget: &TransformExecutionBudget,
) -> Result<Vec<u8>, TransformError> {
    execute_reference_transforms_with_budget(
        signature_node,
        Some(signature_node),
        initial_data,
        transforms,
        options,
        budget,
        budget.xml_parse_work(),
    )
}

/// Execute a reference in its actual source context. The caller supplies any
/// enclosing Signature; `XPath` `here()` still uses the original source XML.
pub(crate) fn execute_reference_transforms_with_budget<'a>(
    source_node: Node<'a, 'a>,
    enveloped_signature: Option<Node<'a, 'a>>,
    initial_data: TransformData<'a>,
    transforms: &[Transform],
    options: TransformOptions<'_>,
    budget: &TransformExecutionBudget,
    xml_parse: &XmlParseWorkBudget,
) -> Result<Vec<u8>, TransformError> {
    ensure_transform_count(transforms.len())?;
    relationship::validate_edition(transforms, options.opc_relationship_edition)?;
    budget.state.begin_chain();
    let context = TransformExecutionContext {
        document: Some(source_node.document()),
        scratch: &Native,
        options,
        budget,
        state: &budget.state,
        xml_parse,
        source_has_signature: enveloped_signature.is_some(),
        resource_base: None,
    };
    execute_transform_chain::<false, _, _, _, _, _, _>(
        source_node,
        ChainStep::untracked(enveloped_signature, initial_data.into()),
        transforms,
        None,
        &context,
        CollectTerminal,
    )
    .map(|output| output.output)
}

/// The replay terminal shares every transform and type adapter with reference
/// verification. Only the final node-set coercion differs for timestamp input.
pub(crate) struct ReplayExecution<'a, Q: structured_asn1::memory::Work> {
    pub(crate) options: TransformOptions<'a>,
    pub(crate) budget: &'a TransformExecutionBudget,
    pub(crate) work: &'a Q,
}

pub(crate) fn replay_reference_transforms<
    'a,
    'w,
    E,
    F,
    Q: structured_asn1::memory::Work,
    I: Instruction,
>(
    source: Node<'a, 'a>,
    signature: Option<Node<'a, 'a>>,
    initial: super::uri::ReferenceInput<'a>,
    transforms: &[I],
    execution: &ReplayExecution<'w, Q>,
    terminal: F,
) -> Result<(), E>
where
    E: From<TransformError>,
    F: TransformTerminal<crate::c14n::scratch::Accounted<'w, Q>, Output = (), Error = E>,
{
    let &ReplayExecution {
        options,
        budget,
        work,
    } = execution;
    ensure_transform_count(transforms.len())?;
    relationship::validate_edition(transforms, options.opc_relationship_edition)?;
    budget.state.begin_chain();
    let scratch = crate::c14n::scratch::Accounted(work);
    let initial = match initial {
        super::uri::ReferenceInput::Xml {
            root,
            with_comments,
        } => ExecutionData::Nodes(Projection::subtree(
            root,
            with_comments,
            &budget.node_set_materialization,
            scratch.node_keys(),
        )?),
        super::uri::ReferenceInput::Binary { bytes, uri } => {
            ExecutionData::from_resource(bytes, uri)
        }
        super::uri::ReferenceInput::Fragment {
            bytes,
            uri,
            selection,
        } => ExecutionData::ResourceFragment {
            bytes,
            uri,
            selection,
        },
    };
    let context = TransformExecutionContext {
        document: Some(source.document()),
        scratch: &scratch,
        options,
        budget,
        state: &budget.state,
        xml_parse: budget.xml_parse_work(),
        source_has_signature: signature.is_some(),
        resource_base: None,
    };
    execute_transform_chain::<true, _, _, _, _, _, _>(
        source,
        ChainStep::untracked(signature, initial),
        transforms,
        None,
        &context,
        terminal,
    )
    .map(|_| ())
}

pub(crate) fn replay_output_limit(budget: &TransformExecutionBudget) -> usize {
    budget.c14n.remaining()
}

pub(crate) fn charge_replay_output(
    budget: &TransformExecutionBudget,
    bytes: usize,
) -> Result<(), TransformError> {
    budget.c14n.charge(bytes).map_err(Into::into)
}

pub(crate) fn replay_c14n_error(
    error: c14n::C14nError,
    budget: &TransformExecutionBudget,
) -> TransformError {
    map_c14n_limit_error(error, &budget.c14n)
}

pub(crate) fn enveloped_signature_for_reference<'a, E, I: Instruction>(
    source: Node<'a, 'a>,
    transforms: &[I],
    mut admit: impl FnMut() -> Result<(), E>,
) -> Result<Option<Node<'a, 'a>>, E> {
    let mut needed = false;
    for transform in transforms {
        admit()?;
        if matches!(transform.view(), InstructionView::Enveloped) {
            needed = true;
            break;
        }
    }
    if !needed {
        return Ok(None);
    }
    for ancestor in source.ancestors() {
        admit()?;
        if ancestor.has_tag_name((XMLDSIG_NS, "Signature")) {
            return Ok(Some(ancestor));
        }
    }
    Ok(None)
}

/// Mutable signing fields that can affect a transform output.
#[cfg(feature = "xmldsig-sign")]
pub(crate) struct TransformDependencyOutput {
    pub(crate) dependencies: Set<usize>,
    /// The output's digest, present when the execution proved the output
    /// independent of every tracked field, so a later execution would repeat
    /// it; with the bytes it covered when the request retains them.
    pub(crate) digest: Option<ReferenceDigest>,
}

struct TransformChainOutput<T> {
    output: T,
    /// Signing reads which tracked template fields reached the output.
    #[cfg(feature = "xmldsig-sign")]
    dependencies: Set<usize>,
}

fn retain_visible_dependencies<K: super::types::projection::Keys, D: DomStorage>(
    nodes: &Projection<'_, K, D>,
    tracking: &mut DependencyTracking,
) -> Result<(), TransformError> {
    let mut failure = None;
    tracking.active_nodes.retain(|tracked| {
        if failure.is_some() {
            return true;
        }
        let Some(node) = nodes.document().get_node(tracked.node_id) else {
            return false;
        };
        match nodes.contains_tree(node) {
            Ok(visible) => visible,
            Err(error) => {
                failure = Some(error);
                true
            }
        }
    });
    failure.map_or(Ok(()), |error| Err(error.into()))
}

pub(crate) trait TransformScratch: super::uri::UriScratch {
    type NodeKeys: Keys;
    type Decoder: crate::xml_input_shared::DecodeStorage;
    type Dom: NameStorage;
    #[cfg(feature = "xslt")]
    fn dom_storage(&self) -> Self::Dom;
    #[cfg(feature = "xslt")]
    fn decoded_capacity(
        text: &<Self::Decoder as crate::xml_input_shared::DecodeStorage>::Text,
    ) -> usize;
    #[cfg(feature = "xslt")]
    fn decoded_text(
        bytes: Self::Bytes,
    ) -> Result<<Self::Decoder as crate::xml_input_shared::DecodeStorage>::Text, TransformError>;
    fn parse_xml<'input>(
        &self,
        xml: &'input str,
        settings: DocumentParseSettings,
        budget: &XmlParseWorkBudget,
    ) -> Result<Document<'input, Self::Dom>, TransformError>;
    fn node_keys(&self) -> Self::NodeKeys;
    /// `bytes` held as this storage holds output: native storage keeps the
    /// vector, an accounted one copies it into its account, which admits it.
    fn adopt_bytes(&self, bytes: Vec<u8>) -> Result<Self::Bytes, TransformError>;
    fn decoder(&self) -> Self::Decoder;
    fn decode_error(
        error: <Self::Decoder as crate::xml_input_shared::DecodeStorage>::Error,
    ) -> TransformError;
    /// Holds memory admitted for one XSLT step until it is dropped.
    #[cfg(feature = "xslt")]
    type Reservation;
    /// Admit up to `maximum` bytes for one XSLT step; returns the admitted size.
    #[cfg(feature = "xslt")]
    fn reserve_workspace(
        &self,
        maximum: usize,
    ) -> Result<(Self::Reservation, usize), TransformError>;
    /// The work [`Scratch::charge`] would admit now; the ceiling of one XSLT step.
    #[cfg(feature = "xslt")]
    fn work_remaining(&self) -> usize;
    #[cfg(feature = "xslt")]
    fn xslt_error(&self, error: &xml_sec_xslt::Error) -> TransformError;
}

impl TransformScratch for Native {
    type NodeKeys = NativeKeys;
    type Decoder = crate::xml_input_shared::NativeStorage;
    type Dom = NativeDom;
    #[cfg(feature = "xslt")]
    fn dom_storage(&self) -> Self::Dom {
        NativeDom
    }
    #[cfg(feature = "xslt")]
    fn decoded_capacity(text: &String) -> usize {
        text.capacity()
    }
    #[cfg(feature = "xslt")]
    #[expect(
        clippy::expect_used,
        reason = "the decoder appends only valid UTF-8 fragments"
    )]
    fn decoded_text(bytes: Vec<u8>) -> Result<String, TransformError> {
        Ok(String::from_utf8(bytes).expect("decoder appended valid UTF-8 fragments"))
    }
    fn parse_xml<'input>(
        &self,
        xml: &'input str,
        settings: DocumentParseSettings,
        budget: &XmlParseWorkBudget,
    ) -> Result<Document<'input>, TransformError> {
        parse_borrowed_with_settings_and_budget(xml, settings, Some(budget))
            .map_err(|error| map_transform_xml_parse_error(error, settings))
    }
    fn decoder(&self) -> Self::Decoder {
        crate::xml_input_shared::NativeStorage
    }
    fn decode_error(error: crate::encoding::XmlEncodingError) -> TransformError {
        map_transform_xml_decode_error(error)
    }
    fn node_keys(&self) -> NativeKeys {
        NativeKeys
    }
    fn adopt_bytes(&self, bytes: Vec<u8>) -> Result<Vec<u8>, TransformError> {
        Ok(bytes)
    }
    #[cfg(feature = "xslt")]
    type Reservation = ();
    #[cfg(feature = "xslt")]
    fn reserve_workspace(&self, maximum: usize) -> Result<((), usize), TransformError> {
        Ok(((), maximum))
    }
    #[cfg(feature = "xslt")]
    fn work_remaining(&self) -> usize {
        // Native execution charges no query account; the policy allowance bounds it.
        usize::MAX
    }
    #[cfg(feature = "xslt")]
    fn xslt_error(&self, error: &xml_sec_xslt::Error) -> TransformError {
        TransformError::Xslt(error.to_string())
    }
}

impl<'w, W: structured_asn1::memory::Work> TransformScratch
    for crate::c14n::scratch::Accounted<'w, W>
{
    type NodeKeys = PaidKeys<'w, W>;
    type Decoder = crate::encoding::AccountedDecoder<'w, W>;
    type Dom = crate::xml::dom::storage::Accounted<'w, W>;
    #[cfg(feature = "xslt")]
    fn dom_storage(&self) -> Self::Dom {
        crate::xml::dom::storage::Accounted(self.0)
    }
    #[cfg(feature = "xslt")]
    fn decoded_capacity(text: &structured_asn1::memory::OwnedText<W>) -> usize {
        text.capacity()
    }
    #[cfg(feature = "xslt")]
    fn decoded_text(
        bytes: structured_asn1::memory::OwnedVec<u8, W>,
    ) -> Result<structured_asn1::memory::OwnedText<W>, TransformError> {
        structured_asn1::memory::OwnedText::from_utf8(bytes).map_err(|error| match error.kind() {
            structured_asn1::memory::TextErrorKind::Resource(cause) => cause.into(),
            structured_asn1::memory::TextErrorKind::Utf8(_) => {
                unreachable!("decoder appended valid UTF-8 fragments")
            }
        })
    }
    fn parse_xml<'input>(
        &self,
        xml: &'input str,
        settings: DocumentParseSettings,
        budget: &XmlParseWorkBudget,
    ) -> Result<Document<'input, Self::Dom>, TransformError> {
        crate::document::parse_borrowed_in(
            xml,
            settings,
            Some(budget),
            crate::xml::dom::storage::Accounted(self.0),
        )
        .map_err(|error| map_transform_xml_parse_error(error, settings))
    }
    fn decoder(&self) -> Self::Decoder {
        crate::encoding::AccountedDecoder(self.0)
    }
    fn decode_error(error: crate::encoding::DecodeError) -> TransformError {
        match error {
            crate::encoding::DecodeError::Encoding(error) => map_transform_xml_decode_error(error),
            crate::encoding::DecodeError::Label(error) => {
                TransformError::AccountedXmlEncoding(error)
            }
            crate::encoding::DecodeError::Execution(error) => error.into(),
        }
    }
    fn node_keys(&self) -> Self::NodeKeys {
        PaidKeys::new(self.0)
    }
    fn adopt_bytes(
        &self,
        bytes: Vec<u8>,
    ) -> Result<structured_asn1::memory::OwnedVec<u8, W>, TransformError> {
        use crate::c14n::scratch::Scratch as _;
        let mut accounted = self.bytes();
        accounted.append(&bytes)?;
        Ok(accounted)
    }
    #[cfg(feature = "xslt")]
    type Reservation = structured_asn1::memory::MemoryReservation;
    #[cfg(feature = "xslt")]
    fn reserve_workspace(
        &self,
        maximum: usize,
    ) -> Result<(Self::Reservation, usize), TransformError> {
        let memory = self.0.memory();
        // An account never admits beyond its limit; clamping to zero grants nothing
        // if that invariant were ever violated.
        let available = memory.limit().saturating_sub(memory.used());
        let granted = maximum.min(available);
        Ok((memory.reserve(granted)?, granted))
    }
    #[cfg(feature = "xslt")]
    fn work_remaining(&self) -> usize {
        structured_asn1::memory::Work::work_remaining(self.0)
    }
    #[cfg(feature = "xslt")]
    fn xslt_error(&self, error: &xml_sec_xslt::Error) -> TransformError {
        current_diagnostic(Diagnostic::Xslt, format_args!("{error}"), self.0)
    }
}

pub(crate) enum ExecutionData<'a, S: TransformScratch, D: DomStorage = NativeDom> {
    Nodes(Projection<'a, S::NodeKeys, D>),
    NativeBinary(Vec<u8>),
    BorrowedBinary(&'a [u8]),
    #[cfg(feature = "xslt")]
    Resource {
        bytes: &'a [u8],
        uri: &'a str,
    },
    Accounted(S::Bytes),
    /// Octets in the query's storage already charged to the canonicalized
    /// output, which keeping them for the caller does not charge again.
    Canonical(S::Bytes),
    /// External bytes and what a fragment selects in them; the chain parses
    /// them before its first transform ([`execute_transform_chain`]), so no
    /// transform or terminal ever receives this.
    ResourceFragment {
        bytes: &'a [u8],
        /// The resource's URI without the fragment, the base of its nodes.
        uri: &'a str,
        selection: super::uri::ResourceSelection,
    },
}

impl<'a> From<TransformData<'a>> for ExecutionData<'a, Native> {
    fn from(value: TransformData<'a>) -> Self {
        match value {
            TransformData::NodeSet(nodes) => Self::Nodes(nodes.projection),
            TransformData::Binary(bytes) => Self::NativeBinary(bytes),
            TransformData::BorrowedBinary(bytes) => Self::BorrowedBinary(bytes),
            TransformData::Resource { bytes, uri } => Self::from_resource(bytes, uri),
            TransformData::ResourceFragment {
                bytes,
                uri,
                selection,
            } => Self::ResourceFragment {
                bytes,
                uri,
                selection,
            },
        }
    }
}

impl<'a, S: TransformScratch, D: DomStorage> ExecutionData<'a, S, D> {
    #[cfg(feature = "xslt")]
    fn from_resource(bytes: &'a [u8], uri: &'a str) -> Self {
        Self::Resource { bytes, uri }
    }
    #[cfg(not(feature = "xslt"))]
    fn from_resource(bytes: &'a [u8], _: &'a str) -> Self {
        // No enabled transform consumes the document-entity URI.
        Self::BorrowedBinary(bytes)
    }
    pub(crate) fn nodes(&self) -> Option<&Projection<'a, S::NodeKeys, D>> {
        match self {
            Self::Nodes(nodes) => Some(nodes),
            _ => None,
        }
    }
    pub(crate) fn binary(&self) -> Option<&[u8]> {
        match self {
            Self::NativeBinary(bytes) => Some(bytes),
            Self::BorrowedBinary(bytes) => Some(bytes),
            #[cfg(feature = "xslt")]
            Self::Resource { bytes, .. } => Some(bytes),
            Self::Accounted(bytes) | Self::Canonical(bytes) => Some(bytes),
            // Its octets are not what the fragment selects.
            Self::Nodes(_) | Self::ResourceFragment { .. } => None,
        }
    }
    /// The URI of the external resource these octets are, as read.
    fn resource_uri(&self) -> Option<&'a str> {
        match self {
            #[cfg(feature = "xslt")]
            Self::Resource { uri, .. } => Some(uri),
            _ => None,
        }
    }
    fn into_nodes(self) -> Result<Projection<'a, S::NodeKeys, D>, TransformError> {
        match self {
            Self::Nodes(nodes) => Ok(nodes),
            _ => Err(TransformError::TypeMismatch {
                expected: "NodeSet",
                got: "Binary",
            }),
        }
    }
}

pub(crate) trait TransformTerminal<S: TransformScratch> {
    type Output;
    type Error: From<TransformError>;

    /// Told, before finishing, whether the settled dependencies of a tracked
    /// chain are empty.
    fn settle(&mut self, _independent: bool) {}

    /// The output of a tracked chain already known to depend on a tracked
    /// node, if this terminal needs nothing more from the chain then.
    fn dependent_output(&self) -> Option<Self::Output> {
        None
    }

    fn finish<D: DomStorage>(
        self,
        data: ExecutionData<'_, S, D>,
        explicit: Option<(&C14nAlgorithm, Option<&str>)>,
        budget: &TransformExecutionBudget,
    ) -> Result<Self::Output, Self::Error>;

    /// Finish a chain whose last transform is Base64, by default on its
    /// materialized output.
    fn finish_base64<D: DomStorage>(
        self,
        data: ExecutionData<'_, S, D>,
        budget: &TransformExecutionBudget,
        scratch: &S,
    ) -> Result<Self::Output, Self::Error>
    where
        Self: Sized,
    {
        let bytes = base64_projection(data.binary(), data.nodes(), budget, scratch)?;
        // The consumed input must not stay pinned while the terminal runs.
        drop(data);
        self.finish(ExecutionData::<S, D>::Accounted(bytes), None, budget)
    }
}

struct CollectTerminal;
impl TransformTerminal<Native> for CollectTerminal {
    type Output = Vec<u8>;
    type Error = TransformError;
    #[expect(
        clippy::expect_used,
        reason = "the implicit C14N URI is a known constant"
    )]
    fn finish<D: DomStorage>(
        self,
        data: ExecutionData<'_, Native, D>,
        _: Option<(&C14nAlgorithm, Option<&str>)>,
        budget: &TransformExecutionBudget,
    ) -> Result<Vec<u8>, TransformError> {
        match data {
            ExecutionData::NativeBinary(bytes)
            | ExecutionData::Accounted(bytes)
            | ExecutionData::Canonical(bytes) => Ok(bytes),
            ExecutionData::BorrowedBinary(bytes) => Ok(bytes.to_vec()),
            #[cfg(feature = "xslt")]
            ExecutionData::Resource { bytes, .. } => Ok(bytes.to_vec()),
            ExecutionData::ResourceFragment { .. } => Err(unparsed_resource_fragment()),
            ExecutionData::Nodes(nodes) => {
                let algorithm =
                    C14nAlgorithm::from_uri(DEFAULT_IMPLICIT_C14N_URI).expect("constant C14N URI");
                let (output, _) = c14n::canonicalize_buffer_in(
                    nodes.document(),
                    &nodes,
                    (&algorithm, None),
                    None,
                    budget.c14n.remaining(),
                    budget.xml_base_resolution(),
                    &Native,
                )
                .map_err(|error| map_c14n_limit_error(error, &budget.c14n))?;
                budget.c14n.charge(output.len())?;
                Ok(output)
            }
        }
    }
}

/// Dependency analysis reads which tracked nodes stay visible, which the chain
/// settles before its terminal. An output independent of them is final, so it
/// is digested here instead of by a second execution; any other output is
/// discarded without decoding or charging it, as the digest pass will.
#[cfg(feature = "xmldsig-sign")]
struct AnalysisTerminal<'p>(Option<DigestRequest<'p>>);
#[cfg(feature = "xmldsig-sign")]
impl TransformTerminal<Native> for AnalysisTerminal<'_> {
    type Output = Option<ReferenceDigest>;
    type Error = ReferenceDigestError;

    fn settle(&mut self, independent: bool) {
        if !independent {
            self.0 = None;
        }
    }

    // A dependent output is discarded, so the chain stops where that is known.
    fn dependent_output(&self) -> Option<Self::Output> {
        Some(None)
    }

    fn finish<D: DomStorage>(
        self,
        data: ExecutionData<'_, Native, D>,
        explicit: Option<(&C14nAlgorithm, Option<&str>)>,
        budget: &TransformExecutionBudget,
    ) -> Result<Self::Output, ReferenceDigestError> {
        self.0
            .map(|request| DigestTerminal(request).finish(data, explicit, budget))
            .transpose()
    }

    fn finish_base64<D: DomStorage>(
        self,
        data: ExecutionData<'_, Native, D>,
        budget: &TransformExecutionBudget,
        scratch: &Native,
    ) -> Result<Self::Output, ReferenceDigestError> {
        self.0
            .map(|request| DigestTerminal(request).finish_base64(data, budget, scratch))
            .transpose()
    }
}

/// Digest of one Reference's final transform output.
pub(crate) struct ReferenceDigest {
    pub(crate) digest: super::DigestOutput,
    /// The hashed bytes, kept only when the caller asked for them.
    pub(crate) pre_digest: Option<Vec<u8>>,
}

/// A transform failure, or the selected provider's digest failure.
#[derive(Debug)]
pub(crate) enum ReferenceDigestError {
    Transform(TransformError),
    Provider(crate::provider::ProviderError),
}

impl From<TransformError> for ReferenceDigestError {
    fn from(error: TransformError) -> Self {
        Self::Transform(error)
    }
}

/// What the terminal digest computes, and whether its input is retained.
#[derive(Clone, Copy)]
pub(crate) struct DigestRequest<'p> {
    pub(crate) provider: &'p dyn crate::provider::CryptoProvider,
    pub(crate) algorithm: super::DigestAlgorithm,
    pub(crate) retain_pre_digest: bool,
    /// The account retained octets are charged to before each is copied.
    pub(crate) retention: RetainedCharge<'p>,
    /// Whether no data at all is digested or refused.
    pub(crate) empty_input: crate::policy::EmptyDigestInput,
}

/// Where retained digest input is charged, before it is copied.
#[derive(Clone, Copy)]
pub(crate) enum RetainedCharge<'p> {
    /// Octets the chain did not canonicalize are charged to its
    /// canonicalization output, as signing keeps its inputs within that one
    /// account; canonicalized octets are charged there as work already.
    #[cfg(feature = "xmldsig-sign")]
    Uncanonicalized,
    /// Every retained octet is charged to this account, as verification
    /// keeps its diagnostic copies within its own budget.
    Every(&'p dyn Fn(usize) -> Result<(), crate::policy::PolicyViolation>),
}

impl RetainedCharge<'_> {
    /// Whether octets the chain did not canonicalize go to its
    /// canonicalization output.
    const fn uncanonicalized(self) -> bool {
        match self {
            #[cfg(feature = "xmldsig-sign")]
            Self::Uncanonicalized => true,
            Self::Every(_) => false,
        }
    }
}

/// Digest input is passed to the provider in blocks of this size: the
/// serializer writes token by token, and each provider update can cross a
/// dynamic dispatch or, for a token, a module call.
const DIGEST_BLOCK: usize = 4096;

/// Feeds final bytes to the digest as they are produced. A provider or
/// retention refusal is kept as the sticky cause; the serializer only sees an
/// I/O stop.
struct DigestWriter<'p> {
    state: ChargedState<'p>,
    block: [u8; DIGEST_BLOCK],
    pending: usize,
    retained: Option<Vec<u8>>,
    /// Charged for each retained chunk before it is copied.
    charge: Option<&'p dyn Fn(usize) -> Result<(), crate::policy::PolicyViolation>>,
    written: usize,
    failure: Option<ReferenceDigestError>,
}

/// The provider's digest state, charging each block before it is hashed.
struct ChargedState<'p> {
    digest: Box<dyn crate::provider::DigestState + 'p>,
    streaming: StreamingWork,
}

impl ChargedState<'_> {
    fn update(&mut self, block: &[u8]) -> Result<(), ReferenceDigestError> {
        self.streaming
            .charge(block.len())
            .map_err(TransformError::from)?;
        self.digest
            .update(block)
            .map_err(ReferenceDigestError::Provider)
    }
}

impl<'p> DigestWriter<'p> {
    /// Starts the digest `request` asks for.
    fn begin(
        request: &DigestRequest<'p>,
        budget: &TransformExecutionBudget,
    ) -> Result<Self, ReferenceDigestError> {
        let digest =
            super::digest::begin_digest(request.provider, request.algorithm, &budget.digest_memory)
                .map_err(ReferenceDigestError::Provider)?;
        let state = ChargedState {
            digest,
            streaming: budget.streaming.clone(),
        };
        Ok(Self::new(
            state,
            request.retain_pre_digest,
            request.retention,
        ))
    }

    fn new(state: ChargedState<'p>, retain: bool, retention: RetainedCharge<'p>) -> Self {
        Self {
            state,
            block: [0; DIGEST_BLOCK],
            pending: 0,
            retained: retain.then(Vec::new),
            charge: match retention {
                #[cfg(feature = "xmldsig-sign")]
                RetainedCharge::Uncanonicalized => None,
                RetainedCharge::Every(charge) => retain.then_some(charge),
            },
            written: 0,
            failure: None,
        }
    }

    fn absorb(&mut self, bytes: &[u8]) -> Result<(), ReferenceDigestError> {
        if let Some(retained) = &mut self.retained {
            if let Some(charge) = self.charge {
                charge(bytes.len()).map_err(TransformError::from)?;
            }
            retained.extend_from_slice(bytes);
        }
        self.digest(bytes)
    }

    fn digest(&mut self, mut bytes: &[u8]) -> Result<(), ReferenceDigestError> {
        // Serializer output is bounded by the remaining canonical budget.
        self.written += bytes.len();
        if self.pending > 0 {
            let taken = bytes.len().min(DIGEST_BLOCK - self.pending);
            self.block[self.pending..self.pending + taken].copy_from_slice(&bytes[..taken]);
            self.pending += taken;
            bytes = &bytes[taken..];
            if self.pending < DIGEST_BLOCK {
                return Ok(());
            }
            self.pending = 0;
            self.state.update(&self.block)?;
        }
        if bytes.len() >= DIGEST_BLOCK {
            // A whole block or more is hashed in place, without a copy.
            return self.state.update(bytes);
        }
        self.block[..bytes.len()].copy_from_slice(bytes);
        self.pending = bytes.len();
        Ok(())
    }

    /// The digest `request` asked for, unless there was no data and the
    /// policy refuses to digest none.
    fn finish(
        mut self,
        request: &DigestRequest<'_>,
    ) -> Result<ReferenceDigest, ReferenceDigestError> {
        admit_digest_input(request.empty_input, self.written)?;
        if self.pending > 0 {
            self.state.update(&self.block[..self.pending])?;
        }
        let digest = super::digest::finish_digest(request.algorithm, &mut *self.state.digest)
            .map_err(ReferenceDigestError::Provider)?;
        Ok(ReferenceDigest {
            digest,
            pre_digest: self.retained,
        })
    }
}

// The serializer stops at the refusal; the terminal reports the retained
// provider or retention failure instead of the serializer's error.
impl c14n::sink::ByteSink for DigestWriter<'_> {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), c14n::C14nError> {
        self.absorb(bytes).map_err(|error| {
            self.failure = Some(error);
            c14n::C14nError::OutputRefused
        })
    }
}

/// Refuses a digest over no data when the policy says so.
fn admit_digest_input(
    decision: crate::policy::EmptyDigestInput,
    written: usize,
) -> Result<(), ReferenceDigestError> {
    if written == 0 && decision == crate::policy::EmptyDigestInput::Refuse {
        return Err(
            TransformError::Policy(crate::policy::PolicyViolation::EmptyDigestInput).into(),
        );
    }
    Ok(())
}

/// Hashes the final transform output without collecting it: a final node set
/// is canonicalized straight into the digest, final octets are hashed in place.
struct DigestTerminal<'p>(DigestRequest<'p>);

impl TransformTerminal<Native> for DigestTerminal<'_> {
    type Output = ReferenceDigest;
    type Error = ReferenceDigestError;
    #[expect(
        clippy::expect_used,
        reason = "execution data without bytes holds nodes, and the implicit C14N URI is a known constant"
    )]
    fn finish<D: DomStorage>(
        self,
        data: ExecutionData<'_, Native, D>,
        explicit: Option<(&C14nAlgorithm, Option<&str>)>,
        budget: &TransformExecutionBudget,
    ) -> Result<ReferenceDigest, ReferenceDigestError> {
        let mut sink = DigestWriter::begin(&self.0, budget)?;
        if let Some(bytes) = data.binary() {
            // Octets a step already charged to the canonicalized output are
            // charged there once, kept or not.
            let charged = matches!(data, ExecutionData::Canonical(_));
            if self.0.retain_pre_digest && self.0.retention.uncanonicalized() && !charged {
                budget
                    .c14n
                    .charge(bytes.len())
                    .map_err(TransformError::from)?;
            }
            sink.absorb(bytes)?;
        } else {
            let nodes = data.nodes().expect("execution has nodes or bytes");
            let implicit;
            let algorithm = if let Some(explicit) = explicit {
                explicit
            } else {
                implicit =
                    C14nAlgorithm::from_uri(DEFAULT_IMPLICIT_C14N_URI).expect("constant C14N URI");
                (&implicit, None)
            };
            let result = c14n::canonicalize_visible_to_writer_in(
                nodes.document(),
                nodes,
                algorithm,
                budget.c14n.remaining(),
                budget.xml_base_resolution(),
                &mut sink,
                &Native,
            );
            if let Some(error) = sink.failure.take() {
                return Err(error);
            }
            result.map_err(|error| map_c14n_limit_error(error, &budget.c14n))?;
            budget
                .c14n
                .charge(sink.written)
                .map_err(TransformError::from)?;
        }
        sink.finish(&self.0)
    }

    // The input allowance is charged for all input before a decoding failure
    // is reported, as the resident transform does.
    fn finish_base64<D: DomStorage>(
        self,
        data: ExecutionData<'_, Native, D>,
        budget: &TransformExecutionBudget,
        scratch: &Native,
    ) -> Result<ReferenceDigest, ReferenceDigestError> {
        let mut sink = DigestWriter::begin(&self.0, budget)?;
        let charge_retained = self.0.retain_pre_digest && self.0.retention.uncanonicalized();
        let mut absorb = |decoded: &[u8]| -> Result<(), ReferenceDigestError> {
            budget.base64.charge_output(decoded.len())?;
            if charge_retained {
                budget
                    .c14n
                    .charge(decoded.len())
                    .map_err(TransformError::from)?;
            }
            sink.absorb(decoded)
        };
        let mut stream = super::base64_stream::Base64Stream::new();
        for_each_base64_input(data.binary(), data.nodes(), scratch, |encoded| {
            budget.base64.charge_input(encoded.len())?;
            stream.feed(encoded, &mut absorb)
        })?;
        if let Some(failure) = stream.finish(&mut absorb)? {
            return Err(TransformError::Base64(failure).into());
        }
        sink.finish(&self.0)
    }
}

/// Digests octets that arrive in pieces, after any number of Base64 steps.
#[cfg(feature = "xml-backend-xmloxide")]
pub(crate) struct OctetDigest<'p> {
    request: DigestRequest<'p>,
    budget: &'p TransformExecutionBudget,
    decoders: Vec<super::base64_stream::Base64Stream>,
    writer: DigestWriter<'p>,
}

#[cfg(feature = "xml-backend-xmloxide")]
impl<'p> OctetDigest<'p> {
    /// Starts `request` on the output of `decoders` Base64 steps.
    pub(crate) fn begin(
        request: DigestRequest<'p>,
        budget: &'p TransformExecutionBudget,
        decoders: usize,
    ) -> Result<Self, ReferenceDigestError> {
        ensure_transform_count(decoders)?;
        Ok(Self {
            writer: DigestWriter::begin(&request, budget)?,
            decoders: (0..decoders)
                .map(|_| super::base64_stream::Base64Stream::new())
                .collect(),
            request,
            budget,
        })
    }

    pub(crate) fn update(&mut self, octets: &[u8]) -> Result<(), ReferenceDigestError> {
        decode(&mut self.decoders, &mut self.writer, self.budget, octets)
    }

    /// The digest of everything passed on, unless a step or the digest
    /// refuses it.
    pub(crate) fn finish(self) -> Result<ReferenceDigest, ReferenceDigestError> {
        let Self {
            request,
            budget,
            decoders,
            mut writer,
        } = self;
        // What a step still holds passes through the steps after it.
        let mut steps = decoders.into_iter();
        while let Some(step) = steps.next() {
            let later = steps.as_mut_slice();
            let mut decoded = |octets: &[u8]| {
                budget.base64.charge_output(octets.len())?;
                decode(later, &mut writer, budget, octets)
            };
            if let Some(failure) = step.finish(&mut decoded)? {
                return Err(TransformError::Base64(failure).into());
            }
        }
        writer.finish(&request)
    }
}

/// Passes `octets` through the Base64 steps `decoders` to `writer`.
#[cfg(feature = "xml-backend-xmloxide")]
fn decode(
    decoders: &mut [super::base64_stream::Base64Stream],
    writer: &mut DigestWriter<'_>,
    budget: &TransformExecutionBudget,
    octets: &[u8],
) -> Result<(), ReferenceDigestError> {
    let Some((step, later)) = decoders.split_first_mut() else {
        return writer.absorb(octets);
    };
    budget.base64.charge_input(octets.len())?;
    step.feed(octets, &mut |decoded: &[u8]| {
        budget.base64.charge_output(decoded.len())?;
        decode(later, writer, budget, decoded)
    })
}

/// Execute a Reference in its actual source context and digest its output as
/// it is produced. Intermediate transforms that need bytes still receive them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn digest_reference_transforms_with_budget<'a>(
    source_node: Node<'a, 'a>,
    enveloped_signature: Option<Node<'a, 'a>>,
    initial_data: TransformData<'a>,
    transforms: &[Transform],
    options: TransformOptions<'_>,
    budget: &TransformExecutionBudget,
    xml_parse: &XmlParseWorkBudget,
    request: DigestRequest<'_>,
) -> Result<ReferenceDigest, ReferenceDigestError> {
    ensure_transform_count(transforms.len())?;
    relationship::validate_edition(transforms, options.opc_relationship_edition)?;
    budget.state.begin_chain();
    let context = TransformExecutionContext {
        document: Some(source_node.document()),
        scratch: &Native,
        options,
        budget,
        state: &budget.state,
        xml_parse,
        source_has_signature: enveloped_signature.is_some(),
        resource_base: None,
    };
    execute_transform_chain::<true, _, _, _, _, _, _>(
        source_node,
        ChainStep::untracked(enveloped_signature, initial_data.into()),
        transforms,
        None,
        &context,
        DigestTerminal(request),
    )
    .map(|output| output.output)
}

#[cfg(test)]
impl<'a> ExecutionData<'a, Native> {
    fn into_native(self) -> TransformData<'a> {
        match self {
            Self::Nodes(projection) => TransformData::NodeSet(super::types::NodeSet { projection }),
            Self::NativeBinary(bytes) | Self::Accounted(bytes) | Self::Canonical(bytes) => {
                TransformData::Binary(bytes)
            }
            Self::BorrowedBinary(bytes) => TransformData::BorrowedBinary(bytes),
            #[cfg(feature = "xslt")]
            Self::Resource { bytes, uri } => TransformData::Resource { bytes, uri },
            Self::ResourceFragment { .. } => {
                unreachable!("the chain parses a resource fragment before any transform")
            }
        }
    }
}

struct DependencyTracking {
    // Node identities are remapped by canonical byte position whenever a later
    // node-set transform reparses C14N output into a new document.
    active_nodes: Vec<TrackedDependencyNode>,
    // Mutable nodes outside the dereferenced input cannot affect ordinary
    // serialization transforms. XPath can still read them through absolute or
    // document-scanning expressions, so retain their indexes until that choice
    // is known rather than treating them as active input provenance.
    dormant_indexes: Set<usize>,
    // Base64 decoding destroys XML identity. Dependencies that crossed that
    // boundary remain conservative because later XPath cannot recover origin.
    opaque_dependencies: Set<usize>,
    canonical_positions: Option<Vec<CanonicalDependencyPosition>>,
}

struct TrackedDependencyNode {
    index: usize,
    node_id: NodeId,
    node_type: NodeType,
}

struct CanonicalDependencyPosition {
    index: usize,
    position: usize,
    node_type: NodeType,
}

/// Where binary chain data came from, relative to the enveloping Signature.
#[derive(Clone, Copy)]
enum SignatureProvenance {
    /// Not tracked C14N output: initial, decoded or transformed octets.
    Untracked,
    /// Tracked C14N output, with the Signature's byte offset when serialized.
    Canonical(Option<usize>),
}

impl DependencyTracking {
    /// Rebind dependencies to a document reparsed from tracked C14N output.
    fn remap_reparsed<D: DomStorage>(&mut self, document: &Document<'_, D>) {
        let Some(positions) = self.canonical_positions.take() else {
            return;
        };
        let mut remapped = Vec::with_capacity(positions.len());
        for tracked in positions {
            if let Some(node) = document.descendants().find(|node| {
                node.node_type() == tracked.node_type && node.range().start == tracked.position
            }) {
                remapped.push(TrackedDependencyNode {
                    index: tracked.index,
                    node_id: node.id(),
                    node_type: tracked.node_type,
                });
            } else {
                // Losing provenance must never become proof that later
                // mutable DigestValue content cannot affect the digest.
                self.opaque_dependencies.insert(tracked.index);
            }
        }
        self.active_nodes = remapped;
    }

    /// Rebind dependencies to the parse of chain octets of `provenance`.
    /// Untracked octets (an external resource) hold no node of the
    /// signature's document, and `XPath` `here()` cannot cross into their parse,
    /// so its dormant nodes are no longer readable.
    fn enter_parse<D: DomStorage>(
        &mut self,
        document: &Document<'_, D>,
        provenance: SignatureProvenance,
    ) {
        self.remap_reparsed(document);
        if matches!(provenance, SignatureProvenance::Untracked) {
            self.dormant_indexes.clear();
        }
    }

    /// Record where each active dependency landed in canonical output; returns
    /// the position of `tracked_element` when it was serialized.
    fn record_canonical_positions(
        &mut self,
        positions: &[(NodeId, usize)],
        tracked_element: Option<NodeId>,
    ) -> Option<usize> {
        let mut canonical_positions = Vec::with_capacity(self.active_nodes.len());
        for tracked in &self.active_nodes {
            if let Some((_, position)) = positions
                .iter()
                .find(|(tracked_id, _)| *tracked_id == tracked.node_id)
            {
                canonical_positions.push(CanonicalDependencyPosition {
                    index: tracked.index,
                    position: *position,
                    node_type: tracked.node_type,
                });
            } else {
                self.opaque_dependencies.insert(tracked.index);
            }
        }
        self.canonical_positions = Some(canonical_positions);
        tracked_element.and_then(|signature_id| {
            positions
                .iter()
                .find(|(tracked_id, _)| *tracked_id == signature_id)
                .map(|(_, position)| *position)
        })
    }

    /// XML identity was lost: every remaining dependency becomes opaque.
    fn discard_provenance(&mut self) {
        self.opaque_dependencies
            .extend(self.active_nodes.drain(..).map(|tracked| tracked.index));
        self.dormant_indexes.clear();
        self.canonical_positions = None;
    }

    /// Keep dependencies still visible after a node-set transform.
    fn retain_after_node_set<K: super::types::projection::Keys, D: DomStorage>(
        &mut self,
        nodes: &Projection<'_, K, D>,
        preserve_excluded_as_opaque: bool,
    ) -> Result<(), TransformError> {
        if preserve_excluded_as_opaque {
            // Copy, then clear: a hash set keeps its capacity this way, and
            // the ordered set has no `drain`.
            self.opaque_dependencies
                .extend(self.dormant_indexes.iter().copied());
            self.dormant_indexes.clear();
        }
        let mut active_nodes = Vec::with_capacity(self.active_nodes.len());
        for tracked in self.active_nodes.drain(..) {
            let remains_visible = match nodes.document().get_node(tracked.node_id) {
                Some(node) => nodes.contains_tree(node).map_err(TransformError::from)?,
                None => false,
            };
            if preserve_excluded_as_opaque {
                // SXD exposes output membership but not which source
                // values a predicate coerced. Structural selection does
                // not depend on mutable DigestValue text, but a value
                // scan may control another node's inclusion, so neither
                // absence nor a later Enveloped removal proves
                // independence: the read stays a dependency either way.
                self.opaque_dependencies.insert(tracked.index);
            }
            if remains_visible {
                active_nodes.push(tracked);
            } else if !preserve_excluded_as_opaque {
                self.dormant_indexes.insert(tracked.index);
            }
        }
        self.active_nodes = active_nodes;
        Ok(())
    }
}

/// Whether a node-set transform may read mutable character data outside its
/// selected output.
fn transform_may_read_mutable_data<I: Instruction>(transform: &I) -> bool {
    match transform.view() {
        InstructionView::XPath(expression) => {
            xpath_may_read_mutable_character_data(expression.expression())
        }
        InstructionView::Filter2(filters) => filters
            .iter()
            .any(|filter| xpath_may_read_mutable_character_data(filter.xpath().expression())),
        // The core cannot see what a caller's step reads.
        InstructionView::Caller(_) => true,
        _ => false,
    }
}

/// Refuse an Enveloped transform over octets that tracked C14N did not produce.
///
/// `XMLDSig` 1.1 §6.6.4 restricts Enveloped to its parent document. Tracked C14N
/// can preserve its identity through serialization; external or decoded octets
/// cannot acquire that provenance from equal bytes.
/// <https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-EnvelopedSignature>
fn reject_untracked_enveloped<S: TransformScratch, I: Instruction>(
    transforms: &[I],
    context: &TransformExecutionContext<'_, S>,
) -> Result<(), TransformError> {
    context.budget.node_filter.charge(transforms.len())?;
    if transforms
        .iter()
        .any(|t| matches!(t.view(), InstructionView::Enveloped))
    {
        return Err(TransformError::CrossDocumentSignatureNode);
    }
    Ok(())
}

/// Check and decode transform octets that a node-set transform must reparse.
fn decode_binary_input<'b, S: TransformScratch>(
    bytes: &'b [u8],
    context: &TransformExecutionContext<'_, S>,
) -> Result<
    crate::xml_input_shared::Decoded<
        'b,
        <S::Decoder as crate::xml_input_shared::DecodeStorage>::Text,
    >,
    TransformError,
> {
    check_xml_octets(bytes, context.budget.xml_parse_settings)?;
    // Decoding is a separate input pass, including malformed-input failures. Reserve it
    // before any transcoding; the subsequent parser charges its own decoded-byte passes.
    context.xml_parse.charge_policy(bytes.len())?;
    crate::xml_input_shared::decode_xml_in(
        bytes,
        context.budget.xml_parse_settings.max_bytes,
        |_, _| Ok(()),
        &context.scratch.decoder(),
    )
    .map_err(S::decode_error)
}

/// The tracked Signature element inside a C14N input, if it is visible there.
fn tracked_signature_element<K: super::types::projection::Keys, D: DomStorage>(
    enveloped_signature: Option<Node<'_, '_, D>>,
    nodes: &Projection<'_, K, D>,
) -> Result<Option<NodeId>, TransformError> {
    Ok(match enveloped_signature {
        Some(signature)
            if core::ptr::eq(signature.document(), nodes.document())
                && nodes.contains_tree(signature)? =>
        {
            Some(signature.id())
        }
        _ => None,
    })
}

/// Canonicalize into native storage, recording dependency positions when tracked.
fn canonicalize_tracked<S: TransformScratch, K: super::types::projection::Keys, D: DomStorage>(
    nodes: &Projection<'_, K, D>,
    algorithm: &C14nAlgorithm,
    tracked_element: Option<NodeId>,
    dependency_tracking: Option<&mut DependencyTracking>,
    context: &TransformExecutionContext<'_, S>,
) -> Result<(Vec<u8>, Option<usize>), TransformError> {
    let mut output = Vec::new();
    let position = if let Some(tracking) = dependency_tracking {
        let mut tracked_ids = tracking
            .active_nodes
            .iter()
            .map(|tracked| tracked.node_id)
            .collect::<Vec<_>>();
        if let Some(signature_id) = tracked_element
            && !tracked_ids.contains(&signature_id)
        {
            tracked_ids.push(signature_id);
        }
        let positions =
            c14n::canonicalize_with_visibility_and_positions_bounded_with_xml_base_budget(
                nodes.document(),
                Some(nodes),
                algorithm,
                &tracked_ids,
                context.budget.c14n.remaining(),
                context.budget.xml_base_resolution(),
                &mut output,
            )
            .map_err(|error| map_c14n_limit_error(error, &context.budget.c14n))?;
        tracking.record_canonical_positions(&positions, tracked_element)
    } else {
        c14n::canonicalize_with_visibility_and_position_bounded_with_xml_base_budget(
            nodes.document(),
            Some(nodes),
            algorithm,
            tracked_element,
            context.budget.c14n.remaining(),
            context.budget.xml_base_resolution(),
            &mut output,
        )
        .map_err(|error| map_c14n_limit_error(error, &context.budget.c14n))?
    };
    context.budget.c14n.charge(output.len())?;
    Ok((output, position))
}

/// Execute the production transform state machine while carrying node origin.
///
/// Dependency analysis deliberately shares this executor with digest
/// computation so binary-to-node-set adaptation and later `XPath` filters cannot
/// drift into a second, incomplete transform model.
///
/// With `digest`, an output proven independent of every tracked node is
/// digested. A chain with an `XPath` step that may read character data is
/// never proven so: after octets drop provenance, a value it reads outside
/// its input is no longer tracked.
#[cfg(feature = "xmldsig-sign")]
pub(crate) fn execute_transforms_with_dependency_nodes<'a>(
    signature_node: Node<'a, 'a>,
    initial_data: TransformData<'a>,
    transforms: &[Transform],
    options: TransformOptions<'_>,
    budget: &TransformExecutionBudget,
    tracked_nodes: Vec<(usize, NodeId)>,
    digest: Option<DigestRequest<'_>>,
) -> Result<TransformDependencyOutput, ReferenceDigestError> {
    ensure_transform_count(transforms.len())?;
    relationship::validate_edition(transforms, options.opc_relationship_edition)?;
    budget.state.begin_chain();
    let mut active_nodes = Vec::with_capacity(tracked_nodes.len());
    let mut opaque_dependencies = Set::default();
    let mut dormant_indexes = Set::default();
    for (index, node_id) in tracked_nodes {
        if let Some(node) = signature_node.document().get_node(node_id) {
            let belongs_to_input = match &initial_data {
                TransformData::NodeSet(nodes) => nodes.contains(node),
                // An external resource holds no node of the document.
                TransformData::Binary(_)
                | TransformData::BorrowedBinary(_)
                | TransformData::Resource { .. }
                | TransformData::ResourceFragment { .. } => false,
            };
            if belongs_to_input {
                active_nodes.push(TrackedDependencyNode {
                    index,
                    node_id,
                    node_type: node.node_type(),
                });
            } else {
                dormant_indexes.insert(index);
            }
        } else {
            opaque_dependencies.insert(index);
        }
    }
    let context = TransformExecutionContext {
        document: Some(signature_node.document()),
        scratch: &Native,
        options,
        budget,
        state: &budget.state,
        xml_parse: budget.xml_parse_work(),
        source_has_signature: true,
        resource_base: None,
    };
    let output = execute_transform_chain::<true, _, _, _, _, _, _>(
        signature_node,
        ChainStep::untracked(Some(signature_node), initial_data.into()),
        transforms,
        Some(DependencyTracking {
            active_nodes,
            dormant_indexes,
            opaque_dependencies,
            canonical_positions: None,
        }),
        &context,
        AnalysisTerminal(
            digest.filter(|_| !transforms.iter().any(transform_may_read_mutable_data)),
        ),
    )?;
    Ok(TransformDependencyOutput {
        dependencies: output.dependencies,
        digest: output.output,
    })
}

fn ensure_transform_count(count: usize) -> Result<(), TransformError> {
    if count > MAX_TRANSFORMS_PER_REFERENCE {
        return Err(transform_resource_limit(
            crate::policy::resource_name::REFERENCE_TRANSFORMS,
            MAX_TRANSFORMS_PER_REFERENCE,
            count,
        ));
    }
    Ok(())
}

/// Chain state carried into the next transform.
struct ChainStep<'e, 'd, S: TransformScratch, D: DomStorage> {
    /// The enveloping Signature inside the current data's document, if any.
    enveloped_signature: Option<Node<'e, 'e, D>>,
    data: ExecutionData<'d, S, D>,
    provenance: SignatureProvenance,
}

impl<'e, 'd, S: TransformScratch, D: DomStorage> ChainStep<'e, 'd, S, D> {
    fn untracked(
        enveloped_signature: Option<Node<'e, 'e, D>>,
        data: ExecutionData<'d, S, D>,
    ) -> Self {
        Self {
            enveloped_signature,
            data,
            provenance: SignatureProvenance::Untracked,
        }
    }
}

/// Apply one transform whose input needs no reparse, returning the next state.
fn apply_chain_step<'e, 'd, S: TransformScratch, D: DomStorage, I: Instruction>(
    source_signature: Node<'_, '_>,
    step: ChainStep<'e, 'd, S, D>,
    transform: &I,
    mut dependency_tracking: Option<&mut DependencyTracking>,
    caller_tree: Option<&Projection<'d, S::NodeKeys, D>>,
    context: &TransformExecutionContext<'_, S>,
) -> Result<ChainStep<'e, 'd, S, D>, TransformError> {
    let ChainStep {
        enveloped_signature,
        data,
        ..
    } = step;
    if let InstructionView::C14n(algo, prefixes) = transform.view()
        && let Some(nodes) = data.nodes()
    {
        let tracked_element = tracked_signature_element(enveloped_signature, nodes)?;
        if S::ACCOUNTED || prefixes.is_some() {
            // Dependency capture uses Native storage. A replay retains only
            // the enclosing Signature's original serialization position.
            debug_assert!(dependency_tracking.is_none());
            let (output, position) = c14n::canonicalize_buffer_in(
                nodes.document(),
                nodes,
                (algo, prefixes),
                tracked_element,
                context.budget.c14n.remaining(),
                context.budget.xml_base_resolution(),
                context.scratch,
            )
            .map_err(|error| map_c14n_limit_error(error, &context.budget.c14n))?;
            context.budget.c14n.charge(output.len())?;
            return Ok(ChainStep {
                enveloped_signature,
                data: ExecutionData::Accounted(output),
                provenance: SignatureProvenance::Canonical(position),
            });
        }
        let (output, position) =
            canonicalize_tracked(nodes, algo, tracked_element, dependency_tracking, context)?;
        return Ok(ChainStep {
            enveloped_signature,
            data: ExecutionData::NativeBinary(output),
            provenance: SignatureProvenance::Canonical(position),
        });
    }

    if S::ACCOUNTED && matches!(transform.view(), InstructionView::Base64) {
        let bytes =
            base64_projection(data.binary(), data.nodes(), context.budget, context.scratch)?;
        if let Some(tracking) = dependency_tracking {
            tracking.discard_provenance();
        }
        return Ok(ChainStep::untracked(
            enveloped_signature,
            ExecutionData::Accounted(bytes),
        ));
    }

    if matches!(transform.view(), InstructionView::Enveloped) {
        let Some(signature) = enveloped_signature else {
            // XMLDSig 1.1 §6.6.4 requires the specified XPath's exact effect.
            // With no source containing Signature, its union adds no node:
            // the predicate is false everywhere. A Signature lost only in a
            // later transform result is different: its source still exists.
            // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-EnvelopedSignature
            let data = if context.source_has_signature {
                data
            } else {
                let ExecutionData::Nodes(nodes) = data else {
                    unreachable!("node-set transforms adapt binary input before execution")
                };
                ExecutionData::Nodes(nodes.empty_like())
            };
            return Ok(ChainStep::untracked(None, data));
        };
        let data = apply_transform_with_context(signature, transform, data, caller_tree, context)?;
        return Ok(ChainStep::untracked(Some(signature), data));
    }

    if !transform_requires_node_set(transform)
        && let (Some(nodes), Some(tracking)) = (data.nodes(), dependency_tracking.as_deref_mut())
    {
        // An octet-consuming transform reads the implicit C14N of the visible nodes
        // (XMLDSig 1.1 section 4.4.3.2), so excluded fields cannot reach its output,
        // exactly as for an explicit C14N step.
        // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-ReferenceProcessingModel
        retain_visible_dependencies(nodes, tracking)?;
        tracking.dormant_indexes.clear();
    }
    let data =
        apply_transform_with_context(source_signature, transform, data, caller_tree, context)?;
    if let Some(tracking) = dependency_tracking {
        if let ExecutionData::Nodes(nodes) = &data {
            tracking.retain_after_node_set(nodes, transform_may_read_mutable_data(transform))?;
        } else {
            tracking.discard_provenance();
        }
    }
    Ok(ChainStep::untracked(enveloped_signature, data))
}

/// The analysis output for a caller's `transform`, which runs once, in the
/// digest pass, as libxmlsec1 runs a chain once (a klass object may hold
/// state configured for that run): every tracked node its input holds is a
/// dependency, and the digest is left to that pass. A step also reaches what
/// its input does not hold (the document through its element, or nodes of
/// the caller's tree a node set it gives names, after an explicit C14N too):
/// signing orders its `Reference` after every other one for that, whatever
/// this analysis records.
fn caller_left_to_digest<
    S: TransformScratch,
    D: DomStorage,
    I: Instruction,
    F: TransformTerminal<S>,
>(
    transform: &I,
    data: &ExecutionData<'_, S, D>,
    tracking: &mut Option<DependencyTracking>,
    finalize: &F,
) -> Result<Option<F::Output>, TransformError> {
    if !matches!(transform.view(), InstructionView::Caller(_)) {
        return Ok(None);
    }
    let (Some(tracking), Some(output)) = (tracking.as_mut(), finalize.dependent_output()) else {
        return Ok(None);
    };
    if let Some(nodes) = data.nodes() {
        retain_visible_dependencies(nodes, tracking)?;
    }
    tracking
        .opaque_dependencies
        .extend(tracking.active_nodes.drain(..).map(|tracked| tracked.index));
    tracking.dormant_indexes.clear();
    Ok(Some(output))
}

/// The terminal's output for a chain that already depends on a tracked node
/// before `transform` runs, when the terminal needs nothing more then.
///
/// An octet-consuming step reads the content of all of its input, so a tracked
/// node already there makes the chain dependent whatever the step produces, as
/// does a dependency that lost its provenance. A dependent output is discarded,
/// so the step need not run on a value not yet filled, where it could fail
/// although the digest pass after the fill succeeds.
fn known_dependent<S: TransformScratch, D: DomStorage, I: Instruction, F: TransformTerminal<S>>(
    transform: &I,
    data: &ExecutionData<'_, S, D>,
    tracking: &mut Option<DependencyTracking>,
    finalize: &F,
) -> Result<Option<F::Output>, TransformError> {
    if let Some(output) = caller_left_to_digest(transform, data, tracking, finalize)? {
        return Ok(Some(output));
    }
    let (Some(tracking), Some(output)) = (tracking.as_mut(), finalize.dependent_output()) else {
        return Ok(None);
    };
    let reads_content = !transform_requires_node_set(transform);
    if reads_content && let Some(nodes) = data.nodes() {
        retain_visible_dependencies(nodes, tracking)?;
        tracking.dormant_indexes.clear();
    }
    let reads_tracked = reads_content
        && (!tracking.active_nodes.is_empty()
            || tracking
                .canonical_positions
                .as_ref()
                .is_some_and(|positions| !positions.is_empty()));
    // A node-set step still runs: Enveloped or a filter can drop tracked nodes
    // the dependencies would otherwise keep, such as the Signature's own values.
    if !reads_content || (!reads_tracked && tracking.opaque_dependencies.is_empty()) {
        return Ok(None);
    }
    tracking.discard_provenance();
    Ok(Some(output))
}

/// Whether a chain's settled dependencies are empty; an untracked chain has none.
fn settled_independent(tracking: Option<&DependencyTracking>) -> bool {
    tracking.is_none_or(|tracking| {
        tracking.active_nodes.is_empty() && tracking.opaque_dependencies.is_empty()
    })
}

fn chain_output<T>(
    output: T,
    #[cfg_attr(not(feature = "xmldsig-sign"), expect(unused_variables))] tracking: &mut Option<
        DependencyTracking,
    >,
) -> TransformChainOutput<T> {
    TransformChainOutput {
        output,
        #[cfg(feature = "xmldsig-sign")]
        dependencies: dependency_indexes(tracking.take()),
    }
}

/// Binary input not produced by tracked canonicalization is a different
/// document. Keep the source signature for `XPath` `here()` semantics, but do
/// not apply its identity to Enveloped.
fn remap_enveloped_signature<'e, D: DomStorage, O: DomStorage>(
    document: &'e Document<'_, D>,
    provenance: SignatureProvenance,
    enveloped_signature: Option<Node<'_, '_, O>>,
) -> Result<Option<Node<'e, 'e, D>>, TransformError> {
    let SignatureProvenance::Canonical(Some(position)) = provenance else {
        return Ok(None);
    };
    document
        .descendants()
        .find(|node| node.is_element() && node.range().start == position)
        .filter(|node| {
            enveloped_signature.is_some_and(|source| node.tag_name() == source.tag_name())
        })
        .map(Some)
        .ok_or(TransformError::CrossDocumentSignatureNode)
}

// Terminal strategy is monomorphized: collecting callers retain their existing
// position/remapping path, while streaming consumers may intercept final C14N.
fn execute_transform_chain<
    's,
    const STREAM_FINAL_C14N: bool,
    T,
    E,
    F,
    S: TransformScratch,
    D: DomStorage,
    I: Instruction,
>(
    source_signature: Node<'s, 's>,
    step: ChainStep<'_, '_, S, D>,
    transforms: &[I],
    dependency_tracking: Option<DependencyTracking>,
    context: &TransformExecutionContext<'_, S>,
    finalize: F,
) -> Result<TransformChainOutput<T>, E>
where
    E: From<TransformError>,
    F: TransformTerminal<S, Output = T, Error = E>,
{
    let ChainStep {
        enveloped_signature,
        data,
        provenance,
    } = step;
    let data = match data {
        ExecutionData::ResourceFragment {
            bytes,
            uri,
            selection,
        } => {
            return resource_fragment_chain::<STREAM_FINAL_C14N, _, _, _, _, _>(
                source_signature,
                (bytes, uri),
                &selection,
                transforms,
                dependency_tracking,
                context,
                finalize,
            );
        }
        data => data,
    };
    let step = ChainStep {
        enveloped_signature,
        data,
        provenance,
    };
    // The caller's tree the chain starts on stays the document a caller
    // step's node set lands on, also after a step gave octets. Only a chain
    // with a caller step needs it; an empty set allocates nothing.
    let caller_tree = step
        .data
        .nodes()
        .filter(|nodes| {
            transforms
                .iter()
                .any(|transform| matches!(transform.view(), InstructionView::Caller(_)))
                && names_caller_nodes(nodes.document().root())
        })
        .map(Projection::empty_like);
    run_transform_chain::<STREAM_FINAL_C14N, _, _, _, _, _, _>(
        source_signature,
        step,
        transforms,
        dependency_tracking,
        caller_tree.as_ref(),
        context,
        finalize,
    )
}

/// The diagnostic of a resource fragment reaching a consumer before the chain
/// parsed it, which [`execute_transform_chain`] does first.
fn unparsed_resource_fragment() -> TransformError {
    TransformError::TypeMismatch {
        expected: "NodeSet",
        got: "ResourceFragment",
    }
}

/// Run `transforms` over the node set `selection` picks in a parse of the
/// external `bytes` (`doc.xml#id`). The bytes are decoded and parsed as a
/// node-set transform reparses octets: under the operation's XML input
/// settings and parse work budget. The selection then takes the place of a
/// same-document dereference, so the chain and its terminal see a node set;
/// every element the ID search visits is charged to the node-filter budget.
/// The parsed document outlives the chain, which runs in this frame.
fn resource_fragment_chain<
    const STREAM_FINAL_C14N: bool,
    T,
    E,
    F,
    S: TransformScratch,
    I: Instruction,
>(
    source_signature: Node<'_, '_>,
    (bytes, uri): (&[u8], &str),
    selection: &super::uri::ResourceSelection,
    transforms: &[I],
    mut dependency_tracking: Option<DependencyTracking>,
    context: &TransformExecutionContext<'_, S>,
    finalize: F,
) -> Result<TransformChainOutput<T>, E>
where
    E: From<TransformError>,
    F: TransformTerminal<S, Output = T, Error = E>,
{
    // The enveloped-signature transform removes the Signature from the
    // document it sits in, which a parsed resource is not.
    reject_untracked_enveloped(transforms, context)?;
    let xml = decode_binary_input(bytes, context)?;
    let settings = DocumentParseSettings {
        allow_dtd: context.options.internal_dtd_allowed(),
        ..context.budget.xml_parse_settings
    };
    let document = context
        .scratch
        .parse_xml(xml.as_ref(), settings, context.xml_parse)?;
    context.state.document_reparsed();
    let node_filter = &context.budget.node_filter;
    let (root, with_comments) = match selection.select(&document, || node_filter.charge(1))? {
        super::uri::SelectedNode::Found(node, with_comments) => (node, with_comments),
        super::uri::SelectedNode::Missing => {
            // Held in the chain's storage: a replay's diagnostic stays
            // charged to its account.
            return Err(context
                .scratch
                .diagnostic(
                    super::uri::UriFailureKind::MissingId,
                    &[selection.id().unwrap_or_default()],
                )
                .into());
        }
    };
    let nodes = Projection::subtree(
        root,
        with_comments,
        &context.budget.node_set_materialization,
        context.scratch.node_keys(),
    )?;
    // No node of the operation's document is in an external resource, and
    // XPath here() cannot cross into it from the parsed resource, so neither
    // active nor dormant signature nodes are inputs of the rest of the chain.
    if let Some(tracking) = &mut dependency_tracking {
        tracking.active_nodes.clear();
        tracking.dormant_indexes.clear();
    }
    let context = context.over_parse(&document, Some(uri));
    run_transform_chain::<STREAM_FINAL_C14N, _, _, _, _, _, _>(
        source_signature,
        ChainStep::untracked(None, ExecutionData::Nodes(nodes)),
        transforms,
        dependency_tracking,
        // A parse of external octets holds no node of a caller's tree.
        None,
        &context,
        finalize,
    )
}

fn run_transform_chain<
    's,
    const STREAM_FINAL_C14N: bool,
    T,
    E,
    F,
    S: TransformScratch,
    D: DomStorage,
    I: Instruction,
>(
    source_signature: Node<'s, 's>,
    step: ChainStep<'_, '_, S, D>,
    transforms: &[I],
    mut dependency_tracking: Option<DependencyTracking>,
    caller_tree: Option<&Projection<'_, S::NodeKeys, D>>,
    context: &TransformExecutionContext<'_, S>,
    mut finalize: F,
) -> Result<TransformChainOutput<T>, E>
where
    E: From<TransformError>,
    F: TransformTerminal<S, Output = T, Error = E>,
{
    let ChainStep {
        enveloped_signature,
        data,
        provenance,
    } = step;
    let Some((transform, remaining)) = transforms.split_first() else {
        if let (Some(nodes), Some(tracking)) = (data.nodes(), &mut dependency_tracking) {
            retain_visible_dependencies(nodes, tracking)?;
        }
        finalize.settle(settled_independent(dependency_tracking.as_ref()));
        let output = finalize.finish(data, None, context.budget)?;
        return Ok(chain_output(output, &mut dependency_tracking));
    };

    if transform_requires_node_set(transform)
        && let Some(bytes) = data.binary()
    {
        if matches!(provenance, SignatureProvenance::Untracked) {
            reject_untracked_enveloped(transforms, context)?;
        }
        // The parsed document must outlive every remaining node-set transform.
        // Recursive execution keeps all borrows scoped to this stack frame and
        // returns only owned digest bytes. Every C14N output is charged before
        // recursion, so these retained buffers remain a bounded subset of the
        // signature-wide canonicalization work budget.
        let xml = decode_binary_input(bytes, context)?;
        let settings = DocumentParseSettings {
            allow_dtd: context.options.internal_dtd_allowed(),
            ..context.budget.xml_parse_settings
        };
        let document = context
            .scratch
            .parse_xml(xml.as_ref(), settings, context.xml_parse)?;
        context.state.document_reparsed();
        let nodes = Projection::subtree(
            document.root(),
            true,
            &context.budget.node_set_materialization,
            context.scratch.node_keys(),
        )?;
        if let Some(tracking) = &mut dependency_tracking {
            tracking.enter_parse(&document, provenance);
        }
        let remapped = remap_enveloped_signature(&document, provenance, enveloped_signature)?;
        return run_transform_chain::<STREAM_FINAL_C14N, _, _, _, _, _, _>(
            source_signature,
            ChainStep::untracked(remapped, ExecutionData::Nodes(nodes)),
            transforms,
            dependency_tracking,
            // The chain left the caller's tree for a parse of its octets,
            // whose nodes no caller node set names; a parsed resource's nodes
            // keep its URI as their base.
            None,
            &context.over_parse(&document, data.resource_uri()),
            finalize,
        );
    }

    if let InstructionView::C14n(algo, prefixes) = transform.view()
        && let Some(nodes) = data.nodes()
    {
        if let Some(tracking) = &mut dependency_tracking {
            retain_visible_dependencies(nodes, tracking)?;
            tracking.dormant_indexes.clear();
        }
        if STREAM_FINAL_C14N && remaining.is_empty() {
            finalize.settle(settled_independent(dependency_tracking.as_ref()));
            let output = finalize.finish(data, Some((algo, prefixes)), context.budget)?;
            return Ok(chain_output(output, &mut dependency_tracking));
        }
    }
    if STREAM_FINAL_C14N
        && remaining.is_empty()
        && matches!(transform.view(), InstructionView::Base64)
    {
        if let Some(tracking) = &mut dependency_tracking {
            if let Some(nodes) = data.nodes() {
                retain_visible_dependencies(nodes, tracking)?;
            }
            tracking.discard_provenance();
        }
        finalize.settle(settled_independent(dependency_tracking.as_ref()));
        let output = finalize.finish_base64(data, context.budget, context.scratch)?;
        return Ok(chain_output(output, &mut dependency_tracking));
    }
    if let Some(output) = known_dependent(transform, &data, &mut dependency_tracking, &finalize)? {
        return Ok(chain_output(output, &mut dependency_tracking));
    }
    let remaining = still_running(transform, remaining, context)?;
    // The step consumes its input, so a decoded or canonicalized predecessor is
    // never pinned in this frame while the rest of the chain runs.
    let next = apply_chain_step(
        source_signature,
        ChainStep {
            enveloped_signature,
            data,
            provenance,
        },
        transform,
        dependency_tracking.as_mut(),
        caller_tree,
        context,
    )?;
    run_transform_chain::<STREAM_FINAL_C14N, _, _, _, _, _, _>(
        source_signature,
        next,
        remaining,
        dependency_tracking,
        caller_tree,
        context,
        finalize,
    )
}

/// The transforms after `transform` that still run. libxmlsec1's historical
/// Relationship output is the canonical form of libxml2's reading of what it
/// serializes, which keeps attribute prefixes the output never declares: the
/// transform writes that form itself, charged as canonical output, and the
/// canonicalization every chain has right after a Relationship transform
/// (`relationship::validate_chain`) would give the same octets after a parse
/// that refuses those prefixes, so it does not run.
fn still_running<'t, I: Instruction, S: TransformScratch>(
    transform: &I,
    remaining: &'t [I],
    context: &TransformExecutionContext<'_, S>,
) -> Result<&'t [I], TransformError> {
    if context.options.opc_relationship_edition
        != crate::policy::OpcRelationshipEdition::XmlSecHistorical
        || !matches!(transform.view(), InstructionView::Relationship(_))
    {
        return Ok(remaining);
    }
    match remaining.split_first() {
        Some((next, rest)) if matches!(next.view(), InstructionView::C14n(..)) => Ok(rest),
        _ => Err(TransformError::Relationship(
            "a relationship transform is immediately followed by canonicalization",
        )),
    }
}

fn map_transform_xml_parse_error(
    error: XmlDocumentError,
    settings: DocumentParseSettings,
) -> TransformError {
    if let XmlDocumentError::Parse(crate::xml::dom::ParseError::SharedExecution(error)) = error {
        return error.into();
    }
    match error.into_policy_violation(settings) {
        Ok(error) => TransformError::Policy(error),
        Err(error) => TransformError::XmlParse(error),
    }
}

/// Refuse transform octets longer than the XML document limit before decoding,
/// which would otherwise measure only the decoded text: UTF-16 and UTF-32
/// input decodes to fewer bytes than it occupies.
fn check_xml_octets(bytes: &[u8], settings: DocumentParseSettings) -> Result<(), TransformError> {
    if bytes.len() > settings.max_bytes {
        return Err(map_transform_xml_parse_error(
            XmlDocumentError::DocumentTooLarge {
                maximum: settings.max_bytes,
                actual: bytes.len(),
            },
            settings,
        ));
    }
    Ok(())
}

fn map_transform_xml_decode_error(error: crate::encoding::XmlEncodingError) -> TransformError {
    match error {
        crate::encoding::XmlEncodingError::DecodedLimit { maximum, actual } => {
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_DOCUMENT,
                maximum,
                actual,
            })
        }
        error => TransformError::XmlParse(XmlDocumentError::Encoding(error)),
    }
}

#[cfg(feature = "xmldsig-sign")]
fn dependency_indexes(tracking: Option<DependencyTracking>) -> Set<usize> {
    let Some(tracking) = tracking else {
        return Set::default();
    };
    tracking
        .active_nodes
        .into_iter()
        .map(|tracked| tracked.index)
        .chain(tracking.opaque_dependencies)
        .collect()
}

fn transform_requires_node_set(transform: &impl Instruction) -> bool {
    match transform.view() {
        InstructionView::Base64 | InstructionView::Relationship(_) => false,
        #[cfg(feature = "xslt")]
        InstructionView::Xslt(_) => false,
        InstructionView::Caller(step) => step.shape.input == CallerDataKind::NodeSet,
        _ => true,
    }
}

fn map_c14n_limit_error(error: c14n::C14nError, budget: &C14nOutputBudget) -> TransformError {
    if c14n::is_output_limit_error(&error) {
        // Rendering already spent work up to the remaining allowance. Mark it
        // consumed so another Reference cannot spend the same budget.
        budget.exhaust();
    }
    if let Some(violation) = map_c14n_resource_policy_violation(
        &error,
        crate::policy::resource_name::CANONICALIZED_BYTES,
        budget.max_bytes,
    ) {
        TransformError::Policy(violation)
    } else {
        TransformError::C14n(error)
    }
}

pub(crate) fn transform_chain_produces_binary<I: Instruction>(
    initial_binary: bool,
    transforms: &[I],
) -> bool {
    transforms
        .last()
        .map_or(initial_binary, |transform| match transform.view() {
            InstructionView::C14n(..)
            | InstructionView::Base64
            | InstructionView::Relationship(_) => true,
            #[cfg(feature = "xslt")]
            InstructionView::Xslt(_) => true,
            InstructionView::Caller(step) => step.shape.output == CallerDataKind::Octets,
            _ => false,
        })
}

/// Whether running `transforms` applies the implicit inclusive C14N 1.0: to a
/// node-set left at the end of the chain, or to one given to an XSLT or a
/// Relationship transform, which read octets (`XMLDSig` 1.1 section 4.4.3.2).
/// <https://www.w3.org/TR/xmldsig-core1/#sec-ReferenceProcessingModel>
pub(crate) fn transform_chain_uses_implicit_c14n<I: Instruction>(
    initial_binary: bool,
    transforms: &[I],
) -> bool {
    let mut binary = initial_binary;
    for transform in transforms {
        #[cfg(feature = "xslt")]
        if !binary && matches!(transform.view(), InstructionView::Xslt(_)) {
            return true;
        }
        // `apply_relationship_transform` renders a node set with it.
        if !binary && matches!(transform.view(), InstructionView::Relationship(_)) {
            return true;
        }
        // A caller step consuming octets takes a node set as its implicit C14N.
        if !binary
            && let InstructionView::Caller(step) = transform.view()
            // A step taking either receives a tree-backed node set as it is;
            // its conversion of other node sets is admitted where it runs.
            && step.shape.input == CallerDataKind::Octets
        {
            return true;
        }
        binary = transform_chain_produces_binary(binary, core::slice::from_ref(transform));
    }
    !binary
}

/// Every transform algorithm running `transforms` executes: the explicit ones
/// in order, then the implicit inclusive C14N 1.0 when the chain applies it.
/// Policy admits exactly these, so audits name exactly these.
/// A caller step taking either receives a node set as it is where it holds
/// the caller's nodes (the document names them, `caller_nodes`, and the chain
/// has not parsed octets again), and as its implicit C14N otherwise.
pub(crate) fn transform_algorithms(
    initial_binary: bool,
    transforms: &[Transform],
    caller_nodes: bool,
) -> impl Iterator<Item = &str> {
    let implicit = transform_chain_uses_implicit_c14n(initial_binary, transforms)
        || either_step_converts(initial_binary, transforms, caller_nodes);
    transforms
        .iter()
        .map(Transform::algorithm_uri)
        .chain(implicit.then_some(DEFAULT_IMPLICIT_C14N_URI))
}

/// [`transform_algorithms`] of the chain over what the `Reference` `uri`
/// gives, in a document naming the caller's nodes when `caller_nodes`.
pub(crate) fn reference_transform_algorithms<'t>(
    uri: Option<&str>,
    transforms: &'t [Transform],
    caller_nodes: bool,
) -> impl Iterator<Item = &'t str> {
    let (initial_binary, caller_nodes) = reference_input(uri, caller_nodes);
    transform_algorithms(initial_binary, transforms, caller_nodes)
}

/// Whether the `Reference` `uri` gives octets, and whether a node set it
/// gives holds the caller's nodes in a document naming them (`caller_nodes`).
fn reference_input(uri: Option<&str>, caller_nodes: bool) -> (bool, bool) {
    (
        uri.is_some_and(super::uri::dereferences_to_octets),
        caller_nodes && uri.is_none_or(super::uri::dereferences_in_document),
    )
}

/// Whether a caller step taking either data receives a node set as its
/// implicit C14N: a node set without the caller's nodes, which a document
/// not naming them (`caller_nodes` false) gives, and which a chain gives
/// once it parsed octets again, whatever the document.
fn either_step_converts(
    initial_binary: bool,
    transforms: &[Transform],
    caller_nodes: bool,
) -> bool {
    let mut kinds = ChainKinds::start(initial_binary, caller_nodes);
    for transform in transforms {
        if !kinds.binary
            && kinds.reparsed
            && let InstructionView::Caller(step) = transform.view()
            && step.shape.input == CallerDataKind::Either
        {
            return true;
        }
        kinds.advance_past(transform);
    }
    false
}

/// Whether the document of `node` names its nodes as the caller's tree does,
/// so a node set crosses to a caller step as those nodes.
pub(crate) fn names_caller_nodes<D: DomStorage>(node: Node<'_, '_, D>) -> bool {
    #[cfg(feature = "external-tree")]
    {
        let document = node.document();
        document.external_node(document.root().id()).is_some()
    }
    #[cfg(not(feature = "external-tree"))]
    {
        let _ = node;
        false
    }
}

/// Map every C14N resource failure governed by the operation policy.
///
/// The output parameters apply only to the bounded-writer case; XML Base
/// component and byte failures carry their own policy maxima in the error.
pub(crate) fn map_c14n_resource_policy_violation(
    error: &c14n::C14nError,
    output_resource: &'static str,
    output_maximum: usize,
) -> Option<crate::policy::PolicyViolation> {
    match error {
        error if c14n::is_output_limit_error(error) => {
            Some(crate::policy::PolicyViolation::ResourceLimit {
                resource: output_resource,
                maximum: output_maximum,
                // The bounded writer stops at the limit, so only the smallest
                // rejected size is known; this sentinel is a lower bound.
                actual: output_maximum.saturating_add(1),
            })
        }
        c14n::C14nError::XmlBaseComponentsTooLarge { max, actual } => {
            Some(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_BASE_COMPONENTS,
                maximum: *max,
                actual: *actual,
            })
        }
        c14n::C14nError::XmlBaseResolutionTooLarge { max_bytes, actual } => {
            Some(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_BASE_RESOLUTION_BYTES,
                maximum: *max_bytes,
                actual: *actual,
            })
        }
        _ => None,
    }
}

#[cfg(feature = "xmldsig-sign")]
pub(crate) fn validate_signing_transform_policy(
    initial_binary: bool,
    transforms: &[Transform],
    allowed: crate::policy::TransformAdmission<'_>,
) -> Result<(), crate::policy::PolicyViolation> {
    validate_transform_policy(initial_binary, transforms, allowed, "signing transform")
}

fn validate_transform_policy(
    initial_binary: bool,
    transforms: &[Transform],
    allowed: crate::policy::TransformAdmission<'_>,
    operation: &'static str,
) -> Result<(), crate::policy::PolicyViolation> {
    if allowed.is_unrestricted() {
        return Ok(());
    }
    for transform in transforms {
        let algorithm = transform.algorithm_uri();
        if !allowed.admits(algorithm) {
            return Err(crate::policy::PolicyViolation::Algorithm {
                operation,
                algorithm: algorithm.to_owned(),
            });
        }
    }
    if transform_chain_uses_implicit_c14n(initial_binary, transforms)
        && !allowed.admits(DEFAULT_IMPLICIT_C14N_URI)
    {
        return Err(crate::policy::PolicyViolation::Algorithm {
            operation,
            algorithm: DEFAULT_IMPLICIT_C14N_URI.to_owned(),
        });
    }
    Ok(())
}

/// Parse a `<Transforms>` element into a `Vec<Transform>`.
///
/// Reads each `<Transform Algorithm="...">` child element and constructs
/// the corresponding [`Transform`] variant. Unrecognized algorithm URIs
/// produce an error.
///
/// For Exclusive C14N, also parses the optional `<InclusiveNamespaces
/// PrefixList="...">` child element.
///
/// # Errors
///
/// Returns [`TransformError`] for an unsupported algorithm URI, malformed
/// transform parameters, or a parse budget exceeded by `XPath` parameters.
pub fn parse_transforms(transforms_node: Node) -> Result<Vec<Transform>, TransformError> {
    parse_transforms_with_budget(transforms_node, &mut XPathSignatureParseBudget::default())
}

pub(crate) fn parse_transforms_with_budget(
    transforms_node: Node,
    signature_budget: &mut XPathSignatureParseBudget,
) -> Result<Vec<Transform>, TransformError> {
    parse_reference_transforms_with_budget(transforms_node, XMLDSIG_NS, signature_budget)
}

pub(crate) fn parse_reference_transforms_with_budget(
    transforms_node: Node,
    container_namespace: &str,
    signature_budget: &mut XPathSignatureParseBudget,
) -> Result<Vec<Transform>, TransformError> {
    parse_reference_transforms_in(
        transforms_node,
        container_namespace,
        signature_budget,
        &Native,
    )
}

/// The chain of `transforms_node` over the input its holding `Reference` or
/// `CipherReference` names: an external resource taken whole gives octets.
pub(crate) fn parse_reference_transforms_in<'a, S: ParseStorage<'a>>(
    transforms_node: Node<'a, 'a>,
    container_namespace: &str,
    signature_budget: &mut XPathSignatureParseBudget,
    scratch: &S,
) -> Result<S::Values<S::Instruction>, TransformError> {
    let uri = transforms_node
        .parent()
        .and_then(|reference| reference.attribute("URI"));
    parse_reference_transforms_over(
        transforms_node,
        container_namespace,
        signature_budget,
        scratch,
        uri,
    )
}

/// The chain of `transforms_node` over what `uri` gives, for a caller that
/// names the input itself (a replay over a URI of its own).
pub(crate) fn parse_reference_transforms_over<'a, S: ParseStorage<'a>>(
    transforms_node: Node<'a, 'a>,
    container_namespace: &str,
    signature_budget: &mut XPathSignatureParseBudget,
    scratch: &S,
    uri: Option<&str>,
) -> Result<S::Values<S::Instruction>, TransformError> {
    // Validate that we received a <ds:Transforms> element.
    if !transforms_node.is_element() {
        return Err(scratch.unsupported(format_args!(
            "expected <Transforms> element but got non-element node"
        )));
    }
    let transforms_tag = transforms_node.tag_name();
    if transforms_tag.name() != "Transforms"
        || transforms_tag.namespace() != Some(container_namespace)
    {
        return Err(
            scratch.unsupported(format_args!("Transforms container has the wrong namespace"))
        );
    }

    let mut chain = scratch.values();
    let mut xpath_state = XPathParseState::new(signature_budget);
    let mut kinds =
        ChainKinds::for_reference(uri, names_caller_nodes(transforms_node.document().root()));

    scratch.charge(transforms_node.children().len())?;
    for child in transforms_node.children() {
        if !child.is_element() {
            if child.is_text()
                && let Some(text) = child.text()
            {
                scratch.charge(text.len())?;
            }
            // XMLDSig 1.1 section 4.4.3.4 and XMLEnc 1.1 section 3.3.1
            // define element-only Transforms content, not arbitrary text.
            // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-Transforms
            // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-CipherReference
            if child.is_text() && !child.text().is_some_and(is_xml_whitespace_only) {
                return Err(
                    scratch.unsupported(format_args!("Transforms must not contain character data"))
                );
            }
            continue;
        }
        ensure_transform_count(chain.len() + 1)?;

        // Only <ds:Transform> children are allowed; fail closed on any other element.
        let tag = child.tag_name();
        if tag.name() != "Transform" || tag.namespace() != Some(XMLDSIG_NS) {
            return Err(scratch.unsupported(format_args!(
                "unexpected child element of <ds:Transforms>; only <ds:Transform> is allowed"
            )));
        }
        scratch.charge(child.attributes().len())?;
        let uri = child.attribute("Algorithm").ok_or_else(|| {
            scratch.unsupported(format_args!("missing Algorithm attribute on <Transform>"))
        })?;

        // Admit the actual chain slot before parsing its potentially owned
        // parameters; a capacity refusal must not pay for a discarded value.
        if chain.len() == chain.capacity() {
            chain.reserve_exact(chain.len().max(1))?;
        }
        scratch.charge(uri.len())?;

        #[cfg(feature = "xslt")]
        if uri == XSLT_TRANSFORM_URI {
            chain.push(parse_xslt_transform(
                child,
                xpath_state.signature_budget,
                scratch,
            )?)?;
            kinds.advance(true, false);
            continue;
        }
        let transform = if uri == ENVELOPED_SIGNATURE_URI {
            scratch.enveloped()
        } else if uri == BASE64_TRANSFORM_URI {
            validate_empty_transform(child, "Base64", scratch)?;
            scratch.base64()
        } else if uri == XPATH_TRANSFORM_URI {
            parse_xpath_transform_with_state(child, &mut xpath_state, scratch)?
        } else if uri == XPATH_FILTER2_TRANSFORM_URI {
            parse_xpath_filter2_transform(child, &mut xpath_state, scratch)?
        } else if uri == RELATIONSHIP_TRANSFORM_URI {
            scratch.relationships(relationship::parse_selectors_in(
                child,
                &xpath_state.signature_budget.opc_workspace,
                xpath_state.signature_budget.max_relationship_source_ids,
                scratch,
            )?)
        } else if let Some(algo) = C14nAlgorithm::from_uri(uri) {
            // For exclusive C14N, check for InclusiveNamespaces child
            let prefixes = if algo.mode() == c14n::C14nMode::Exclusive1_0 {
                scratch.charge(child.children().len())?;
                parse_inclusive_prefixes(
                    child,
                    xpath_state.signature_budget.absent_prefix_list,
                    scratch,
                )?
            } else {
                None
            };
            scratch.canonicalization(algo, prefixes)
        } else if let Some(shape) = xpath_state.signature_budget.callers.shape(uri, child) {
            // An algorithm the core does not implement runs as the caller's
            // transform of this element, which holds its parameters.
            scratch.caller(uri, child, kinds.resolve(shape))
        } else {
            return Err(scratch.unsupported(format_args!("{uri}")));
        };
        kinds.advance_past(&transform);
        chain.push(transform)?;
    }

    scratch.charge(chain.len())?;
    relationship::validate_chain(&chain)?;
    Ok(chain)
}

/// Whether this build runs `algorithm`, the algorithm of the `<Transform>`
/// element `element`, natively or as one of `callers`'s, judged without
/// parsing its parameters: the algorithms [`parse_transforms`] accepts before
/// it reports an unsupported transform.
pub(crate) fn runs_transform(
    algorithm: &str,
    element: Node<'_, '_>,
    callers: &AdmittedCallers,
) -> bool {
    #[cfg(feature = "xslt")]
    if algorithm == XSLT_TRANSFORM_URI {
        return true;
    }
    [
        ENVELOPED_SIGNATURE_URI,
        BASE64_TRANSFORM_URI,
        XPATH_TRANSFORM_URI,
        XPATH_FILTER2_TRANSFORM_URI,
        RELATIONSHIP_TRANSFORM_URI,
    ]
    .contains(&algorithm)
        || C14nAlgorithm::from_uri(algorithm).is_some()
        || callers.shape(algorithm, element).is_some()
}

#[cfg(feature = "xslt")]
fn parse_xslt_transform<'a, S: ParseStorage<'a>>(
    transform_node: Node<'a, 'a>,
    budget: &XPathSignatureParseBudget,
    scratch: &S,
) -> Result<S::Instruction, TransformError> {
    // XMLDSig 1.1 section 6.6.5: the XSLT namespace-qualified stylesheet element "MUST be
    // the sole child of the Transform element"; comments, processing instructions and
    // whitespace around it are not content.
    // <https://www.w3.org/TR/xmldsig-core1/#sec-XSLT>
    scratch.charge(transform_node.children().len())?;
    let mut elements = 0usize;
    for child in transform_node.children() {
        if child.is_element() {
            elements += if xslt::is_stylesheet_element(child) {
                1
            } else {
                2
            };
        } else if child.is_text()
            && let Some(text) = child.text()
        {
            scratch.charge(text.len())?;
            if !is_xml_whitespace_only(text) {
                elements = usize::MAX;
                break;
            }
        }
    }
    if elements != 1 {
        return Err(scratch.unsupported(format_args!(
            "XSLT transform requires one stylesheet element as its sole content"
        )));
    }
    // XML 1.0 section 4.4 includes entity replacement in the parsed tree.
    // Child source ranges may point backward into the DTD, so capture/execute
    // that tree, never a slice between the first and last child's offsets.
    // https://www.w3.org/TR/2008/REC-xml-20081126/#entproc
    scratch.xslt(transform_node, &budget.xslt, budget.xslt_semantics)
}

/// Validate transforms whose XML syntax does not define parameter content.
fn validate_empty_transform<'a, S: ParseStorage<'a>>(
    transform_node: Node<'a, 'a>,
    transform_name: &'static str,
    scratch: &S,
) -> Result<(), TransformError> {
    scratch.charge(transform_node.children().len())?;
    for child in transform_node.children() {
        if child.is_text()
            && let Some(text) = child.text()
        {
            scratch.charge(text.len())?;
        }
        if child.is_element()
            || (child.is_text()
                && child
                    .text()
                    .is_some_and(|text| !is_xml_whitespace_only(text)))
        {
            return Err(scratch.unsupported(format_args!(
                "{transform_name} transform must not contain parameters"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn parse_xpath_transform(transform_node: Node) -> Result<Transform, TransformError> {
    parse_xpath_transform_with_state(
        transform_node,
        &mut XPathParseState::new(&mut XPathSignatureParseBudget::default()),
        &Native,
    )
}

fn parse_xpath_transform_with_state<'a, S: ParseStorage<'a>>(
    transform_node: Node<'a, 'a>,
    xpath_state: &mut XPathParseState,
    scratch: &S,
) -> Result<S::Instruction, TransformError> {
    let mut xpath_node = None;

    scratch.charge(transform_node.children().len())?;
    for child in transform_node.children() {
        if child.is_text()
            && let Some(text) = child.text()
        {
            scratch.charge(text.len())?;
        }
        if child.is_text() && child.text().is_some_and(is_xml_whitespace_only) {
            continue;
        }
        if child.is_comment() || child.is_pi() {
            continue;
        }
        if !child.is_element() {
            return Err(scratch.xpath_error(format_args!(
                "XPath transform contains non-whitespace parameter content"
            )));
        }
        let tag = child.tag_name();
        if tag.name() == "XPath" && tag.namespace() == Some(XMLDSIG_NS) {
            if xpath_node.is_some() {
                return Err(scratch.xpath_error(format_args!(
                    "XPath transform must contain exactly one XMLDSig <XPath> child element"
                )));
            }
            xpath_node = Some(child);
        } else {
            return Err(scratch.xpath_error(format_args!(
                "XPath transform allows only a single XMLDSig <XPath> child element"
            )));
        }
    }

    let xpath_node = xpath_node.ok_or_else(|| {
        scratch.xpath_error(format_args!(
            "XPath transform requires a single XMLDSig <XPath> child element"
        ))
    })?;
    if xpath_node.attributes().len() != 0 {
        return Err(scratch.xpath_error(format_args!("XMLDSig <XPath> does not allow attributes")));
    }
    let xpath = parse_xpath_expression(xpath_node, transform_node.id(), xpath_state, scratch)?;

    scratch.charge(xpath.expression().len())?;
    let mut signature_prefix = false;
    if xpath.expression() == ENVELOPED_SIGNATURE_XPATH_EXPR {
        for (prefix, uri) in xpath.namespaces() {
            scratch.charge(prefix.len() + uri.len())?;
            if prefix == "dsig" {
                signature_prefix = uri == XMLDSIG_NS;
                break;
            }
        }
    }
    if signature_prefix {
        Ok(scratch.exclude_signatures())
    } else {
        Ok(scratch.xpath(xpath))
    }
}

fn parse_xpath_filter2_transform<'a, S: ParseStorage<'a>>(
    transform_node: Node<'a, 'a>,
    xpath_state: &mut XPathParseState,
    scratch: &S,
) -> Result<S::Instruction, TransformError> {
    let mut filters = scratch.values();
    scratch.charge(transform_node.children().len())?;
    for child in transform_node.children() {
        if child.is_text()
            && let Some(text) = child.text()
        {
            scratch.charge(text.len())?;
        }
        if child.is_text() && child.text().is_some_and(is_xml_whitespace_only) {
            continue;
        }
        if child.is_comment() || child.is_pi() {
            continue;
        }
        if !child.is_element()
            || child.tag_name().name() != "XPath"
            || child.tag_name().namespace() != Some(XPATH_FILTER2_TRANSFORM_URI)
        {
            return Err(scratch.xpath_error(format_args!(
                "XPath Filter 2.0 allows only filter-namespace <XPath> children"
            )));
        }
        if filters.len() == xpath_state.signature_budget.max_filters {
            return Err(transform_resource_limit(
                crate::policy::resource_name::XPATH_FILTERS,
                xpath_state.signature_budget.max_filters,
                filters.len().saturating_add(1),
            ));
        }
        let invalid_attributes = || {
            scratch.xpath_error(format_args!(
                "XPath Filter 2.0 <XPath> requires only the unqualified Filter attribute"
            ))
        };
        if child.attributes().len() != 1 {
            return Err(invalid_attributes());
        }
        scratch.charge(1)?;
        let filter = child.attribute("Filter").ok_or_else(invalid_attributes)?;
        let operation = match filter {
            "intersect" => XPathFilterOperation::Intersect,
            "subtract" => XPathFilterOperation::Subtract,
            "union" => XPathFilterOperation::Union,
            value => {
                return Err(scratch.xpath_error(format_args!(
                    "unsupported XPath Filter 2.0 operation: {value}"
                )));
            }
        };
        if filters.len() == filters.capacity() {
            filters.reserve_exact(filters.len().max(1))?;
        }
        filters.push(scratch.filter(
            operation,
            parse_xpath_expression(child, transform_node.id(), xpath_state, scratch)?,
        ))?;
    }
    if filters.is_empty() {
        return Err(scratch.xpath_error(format_args!(
            "XPath Filter 2.0 requires at least one expression"
        )));
    }
    Ok(scratch.filters(filters))
}

fn parse_xpath_expression<'a, S: ParseStorage<'a>>(
    xpath_node: Node<'a, 'a>,
    transform_node: NodeId,
    xpath_state: &mut XPathParseState,
    scratch: &S,
) -> Result<S::Expression, TransformError> {
    let source_text = source::read(
        xpath_node,
        xpath_state.signature_budget.max_expression_bytes,
        scratch,
    )?;
    let source = source_text.view()?;
    if source.is_empty() {
        return Err(scratch.xpath_error(format_args!("XPath expression must not be empty")));
    }
    xpath_state.signature_budget.charge()?;
    if source.len() > xpath_state.signature_budget.max_expression_bytes {
        return Err(transform_resource_limit(
            crate::policy::resource_name::XPATH_EXPRESSION_BYTES,
            xpath_state.signature_budget.max_expression_bytes,
            source.len(),
        ));
    }
    scratch.charge(source.len())?;
    let complexity = crate::xmldsig::xpath::xpath_expression_complexity(source);
    if complexity > xpath_state.signature_budget.max_expression_complexity {
        return Err(transform_resource_limit(
            crate::policy::resource_name::XPATH_EXPRESSION_COMPLEXITY,
            xpath_state.signature_budget.max_expression_complexity,
            complexity,
        ));
    }
    scratch.validate_xpath(
        source,
        xpath_state.signature_budget.max_expression_bytes,
        xpath_state.signature_budget.max_expression_complexity,
    )?;

    let mut namespaces = XPathNamespaceBudget::with_limits(
        xpath_state.signature_budget.max_namespace_bindings,
        xpath_state.signature_budget.max_namespace_bytes,
    );
    for namespace in xpath_node.namespaces() {
        scratch.charge(1)?;
        if let Some(prefix) = namespace.name() {
            scratch.charge(prefix.len() + namespace.uri().len())?;
            namespaces.charge(prefix, namespace.uri())?;
        }
    }
    if xpath_state.document_identity.is_none() {
        scratch.charge(xpath_node.document().input_text().len())?;
    }
    Ok(scratch.expression(
        source_text,
        xpath_node,
        XPathHereNodes {
            // XMLDSig defines here() as the parent element of the text node
            // bearing the expression, not as the text node itself.
            specification_xpath_element: xpath_node.id(),
            xmlsec_legacy_transform_element: transform_node,
            // NodeId is only meaningful within one semantic DOM Document. Keep an
            // owned content identity so parsed transforms cannot outlive the
            // source and later alias unrelated nodes carrying the same indices.
            document: xpath_state.document_identity(xpath_node.document()),
        },
    ))
}

struct XPathParseState<'a> {
    document_identity: Option<XPathDocumentIdentity>,
    signature_budget: &'a mut XPathSignatureParseBudget,
}

impl<'a> XPathParseState<'a> {
    fn new(signature_budget: &'a mut XPathSignatureParseBudget) -> Self {
        Self {
            document_identity: None,
            signature_budget,
        }
    }

    fn document_identity(&mut self, document: &Document<'_>) -> XPathDocumentIdentity {
        *self
            .document_identity
            .get_or_insert_with(|| XPathDocumentIdentity::from_document(document))
    }
}

/// Parse/compile work shared by every Reference in one Signature, including
/// repeated Manifest parses required by dependency-ordered signing.
pub(crate) struct XPathSignatureParseBudget {
    #[cfg(feature = "xslt")]
    xslt: Rc<xslt::Allowance>,
    opc_workspace: relationship::WorkspaceBudget,
    expressions: usize,
    max_expressions: usize,
    max_expression_bytes: usize,
    max_expression_complexity: usize,
    max_namespace_bindings: usize,
    max_namespace_bytes: usize,
    max_filters: usize,
    /// The policy's `max_relationship_source_ids`, per relationship transform.
    max_relationship_source_ids: usize,
    /// The policy's reading of an `InclusiveNamespaces` without `PrefixList`.
    absent_prefix_list: crate::policy::AbsentPrefixList,
    /// The semantics the operation compiles its stylesheets under, which
    /// decides what reading one copies from its `<Transform>`.
    #[cfg(feature = "xslt")]
    xslt_semantics: crate::policy::XsltStylesheetSemantics,
    /// The operation's caller transforms.
    callers: AdmittedCallers,
}

/// What an operation's caller transforms implement, read from the registry
/// once for the whole operation.
#[derive(Clone, Default)]
pub(crate) struct AdmittedCallers {
    algorithms: Vec<(String, super::caller::CallerTransformShape)>,
    /// The shape of single elements whose transform differs from their
    /// algorithm's.
    #[cfg(feature = "external-tree")]
    elements: Vec<(
        crate::document::external::ExternalNode,
        super::caller::CallerTransformShape,
    )>,
}

impl AdmittedCallers {
    /// Admits `algorithms`, with no element of its own shape.
    #[cfg(all(test, feature = "xmldsig-sign"))]
    pub(crate) fn listing(algorithms: Vec<(String, super::caller::CallerTransformShape)>) -> Self {
        Self {
            algorithms,
            #[cfg(feature = "external-tree")]
            elements: Vec::new(),
        }
    }

    /// These, with `elements` keeping their own shapes.
    #[cfg(all(test, feature = "external-tree", feature = "xmldsig-sign"))]
    pub(crate) fn with_elements(
        self,
        elements: Vec<(
            crate::document::external::ExternalNode,
            super::caller::CallerTransformShape,
        )>,
    ) -> Self {
        Self { elements, ..self }
    }

    /// Reads what `callers` implements.
    pub(crate) fn read(callers: &dyn super::caller::CallerTransforms) -> Self {
        Self {
            algorithms: callers.algorithms(),
            #[cfg(feature = "external-tree")]
            elements: callers.element_shapes(),
        }
    }

    /// The shape of the caller transform of `algorithm` for the `<Transform>`
    /// element `element`, if one is admitted.
    pub(crate) fn shape(
        &self,
        algorithm: &str,
        element: Node<'_, '_>,
    ) -> Option<super::caller::CallerTransformShape> {
        let shape = self
            .algorithms
            .iter()
            .find(|(registered, _)| registered == algorithm)
            .map(|(_, shape)| *shape)?;
        #[cfg(feature = "external-tree")]
        if let Some(external) = element.document().external_node(element.id())
            && let Some((_, own)) = self.elements.iter().find(|(node, _)| *node == external)
        {
            return Some(*own);
        }
        #[cfg(not(feature = "external-tree"))]
        let _ = element;
        Some(shape)
    }
}

/// The data reaching each step of a chain as it is read, which resolves the
/// output of a caller step that gives the kind it receives
/// ([`CallerDataKind::Either`] as output). It follows the conversions the
/// chain runs: a step taking either kind receives a node set as it is only
/// while the chain still holds nodes of the caller's tree.
#[derive(Clone, Copy)]
pub(crate) struct ChainKinds {
    binary: bool,
    /// Whether a node set here is no longer one of the caller's tree: the
    /// document names none, or the chain parsed octets again.
    reparsed: bool,
    /// Whether the chain starts on the caller's tree, which a caller step
    /// giving a node set lands on again, whatever ran before it.
    caller_tree: bool,
}

impl ChainKinds {
    /// The data a chain starts from: octets for a dereference outside the
    /// document (`initial_binary`), else a node set, of the caller's tree
    /// when the document names its nodes (`caller_nodes`).
    pub(crate) const fn start(initial_binary: bool, caller_nodes: bool) -> Self {
        let caller_tree = !initial_binary && caller_nodes;
        Self {
            binary: initial_binary,
            reparsed: !caller_tree,
            caller_tree,
        }
    }

    /// The data the `Reference` `uri` gives a chain in a document naming the
    /// caller's nodes when `caller_nodes`: an external resource taken whole
    /// gives octets, a fragment of one a parse of it, and a same-document
    /// URI (or none) the document's own node set.
    pub(crate) fn for_reference(uri: Option<&str>, caller_nodes: bool) -> Self {
        let (initial_binary, caller_nodes) = reference_input(uri, caller_nodes);
        Self::start(initial_binary, caller_nodes)
    }

    /// Whether the data here is octets.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) const fn binary(self) -> bool {
        self.binary
    }

    /// `shape` with an output giving what the step receives resolved to the
    /// kind it receives here.
    pub(crate) fn resolve(
        self,
        shape: super::caller::CallerTransformShape,
    ) -> super::caller::CallerTransformShape {
        if shape.output != CallerDataKind::Either {
            return shape;
        }
        let receives_nodes = match shape.input {
            CallerDataKind::NodeSet => true,
            CallerDataKind::Octets => false,
            CallerDataKind::Either => !self.binary && !self.reparsed,
        };
        super::caller::CallerTransformShape {
            output: if receives_nodes {
                CallerDataKind::NodeSet
            } else {
                CallerDataKind::Octets
            },
            ..shape
        }
    }

    /// Past a step whose output is octets when `binary`; `caller_nodes` says
    /// the step is the caller's and gives a node set. That set is of the
    /// caller's tree the chain started on, as it runs: a step giving one on a
    /// parse of the chain's octets, or on a document without the tree, is
    /// refused when it runs.
    pub(crate) fn advance(&mut self, binary: bool, caller_nodes: bool) {
        self.binary = binary;
        self.reparsed = if caller_nodes && self.caller_tree {
            false
        } else {
            self.reparsed | binary
        };
    }

    /// Past `transform` of a parsed chain.
    fn advance_past<I: Instruction>(&mut self, transform: &I) {
        let caller_nodes = matches!(
            transform.view(),
            InstructionView::Caller(step) if step.shape.output == CallerDataKind::NodeSet
        );
        self.advance(
            transform_chain_produces_binary(self.binary, core::slice::from_ref(transform)),
            caller_nodes,
        );
    }
}

impl Default for XPathSignatureParseBudget {
    fn default() -> Self {
        Self {
            #[cfg(feature = "xslt")]
            xslt: Rc::default(),
            opc_workspace: relationship::WorkspaceBudget::parameters(
                crate::hard_limits::OPC_PARAMETER_BYTE_CEILING,
            ),
            expressions: 0,
            max_expressions: MAX_XPATH_EXPRESSIONS_PER_SIGNATURE,
            max_expression_bytes: MAX_XPATH_EXPRESSION_BYTES,
            max_expression_complexity: crate::hard_limits::XPATH_EXPRESSION_COMPLEXITY_CEILING,
            max_namespace_bindings: MAX_XPATH_NAMESPACE_BINDINGS,
            max_namespace_bytes: MAX_XPATH_NAMESPACE_BYTES,
            max_filters: MAX_XPATH_FILTERS,
            max_relationship_source_ids: crate::hard_limits::RELATIONSHIP_SOURCE_ID_CEILING,
            absent_prefix_list: crate::policy::AbsentPrefixList::default(),
            #[cfg(feature = "xslt")]
            xslt_semantics: crate::policy::XsltStylesheetSemantics::default(),
            callers: AdmittedCallers::default(),
        }
    }
}

impl XPathSignatureParseBudget {
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn validate_relationship_selectors(
        &self,
        selectors: &[RelationshipSelector],
    ) -> Result<(), TransformError> {
        relationship::validate_owned_selectors(
            selectors,
            &self.opc_workspace,
            self.max_relationship_source_ids,
        )
    }

    /// The parse budget of an operation that compiles its stylesheets under
    /// `semantics`, which decides what reading one copies from its
    /// `<Transform>`, so verification reads them as signing did.
    pub(crate) fn from_resources(
        resources: &crate::policy::ResourcePolicy,
        xml: crate::policy::XmlInputPolicy,
        semantics: crate::policy::XsltStylesheetSemantics,
    ) -> Self {
        Self::from_resource_parts(
            resources,
            xml,
            semantics,
            #[cfg(feature = "xslt")]
            Rc::new(xslt::Allowance::new(resources)),
        )
    }

    fn from_resource_parts(
        resources: &crate::policy::ResourcePolicy,
        xml: crate::policy::XmlInputPolicy,
        semantics: crate::policy::XsltStylesheetSemantics,
        #[cfg(feature = "xslt")] xslt: Rc<xslt::Allowance>,
    ) -> Self {
        #[cfg(not(feature = "xslt"))]
        let _ = semantics;
        Self {
            #[cfg(feature = "xslt")]
            xslt,
            opc_workspace: relationship::WorkspaceBudget::parameters(
                resources.max_opc_parameter_bytes,
            ),
            expressions: 0,
            max_expressions: resources.max_xpath_expressions,
            max_expression_bytes: resources.max_xpath_expression_bytes,
            max_expression_complexity: resources.max_xpath_expression_complexity,
            max_namespace_bindings: resources.max_xpath_namespace_bindings,
            max_namespace_bytes: resources.max_xpath_namespace_bytes,
            max_filters: resources.max_xpath_filters,
            max_relationship_source_ids: resources.max_relationship_source_ids,
            absent_prefix_list: xml.absent_prefix_list,
            #[cfg(feature = "xslt")]
            xslt_semantics: semantics,
            callers: AdmittedCallers::default(),
        }
    }

    /// The operation's reading of an `InclusiveNamespaces` without
    /// `PrefixList`.
    pub(crate) const fn absent_prefix_list(&self) -> crate::policy::AbsentPrefixList {
        self.absent_prefix_list
    }

    /// Admits `callers`, read once for the operation, as caller transforms of
    /// the chains this budget parses.
    pub(crate) fn admit_callers(&mut self, callers: AdmittedCallers) {
        self.callers = callers;
    }

    /// The caller transforms admitted, read once for the operation.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn admitted_callers(&self) -> &AdmittedCallers {
        &self.callers
    }

    /// The parse budget of an operation that runs its chains within
    /// `execution` and compiles its stylesheets under `semantics`.
    pub(crate) fn for_execution(
        resources: &crate::policy::ResourcePolicy,
        xml: crate::policy::XmlInputPolicy,
        semantics: crate::policy::XsltStylesheetSemantics,
        execution: &TransformExecutionBudget,
    ) -> Self {
        #[cfg(not(feature = "xslt"))]
        let _ = execution;
        Self::from_resource_parts(
            resources,
            xml,
            semantics,
            #[cfg(feature = "xslt")]
            Rc::clone(&execution.xslt),
        )
    }

    pub(crate) fn charge(&mut self) -> Result<(), TransformError> {
        self.expressions = self
            .expressions
            .checked_add(1)
            .ok_or_else(|| self.error())?;
        if self.expressions > self.max_expressions {
            return Err(self.error());
        }
        Ok(())
    }

    pub(crate) fn validate_expression(&mut self, source: &str) -> Result<(), TransformError> {
        if source.is_empty() {
            return Err(TransformError::XPath(
                "XPath expression must not be empty".into(),
            ));
        }
        self.charge()?;
        if source.len() > self.max_expression_bytes {
            return Err(transform_resource_limit(
                crate::policy::resource_name::XPATH_EXPRESSION_BYTES,
                self.max_expression_bytes,
                source.len(),
            ));
        }
        let complexity = crate::xmldsig::xpath::xpath_expression_complexity(source);
        if complexity > self.max_expression_complexity {
            return Err(transform_resource_limit(
                crate::policy::resource_name::XPATH_EXPRESSION_COMPLEXITY,
                self.max_expression_complexity,
                complexity,
            ));
        }
        crate::xmldsig::xpath::compile_xpath_with_policy_limits(
            source,
            self.max_expression_bytes,
            self.max_expression_complexity,
        )
        .map(|_| ())
        .map_err(TransformError::XPath)
    }

    pub(crate) fn validate_namespaces(
        &self,
        namespaces: &BTreeMap<String, String>,
    ) -> Result<(), TransformError> {
        let mut budget = XPathNamespaceBudget::with_limits(
            self.max_namespace_bindings,
            self.max_namespace_bytes,
        );
        for (prefix, uri) in namespaces {
            budget.charge(prefix, uri)?;
        }
        Ok(())
    }

    fn error(&self) -> TransformError {
        transform_resource_limit(
            crate::policy::resource_name::XPATH_EXPRESSIONS,
            self.max_expressions,
            self.expressions.max(self.max_expressions.saturating_add(1)),
        )
    }
}

struct XPathNamespaceBudget {
    bindings: usize,
    bytes: usize,
    max_bindings: usize,
    max_bytes: usize,
}

impl Default for XPathNamespaceBudget {
    fn default() -> Self {
        Self::with_limits(MAX_XPATH_NAMESPACE_BINDINGS, MAX_XPATH_NAMESPACE_BYTES)
    }
}

impl XPathNamespaceBudget {
    fn with_limits(max_bindings: usize, max_bytes: usize) -> Self {
        Self {
            bindings: 0,
            bytes: 0,
            max_bindings,
            max_bytes,
        }
    }

    fn charge(&mut self, prefix: &str, uri: &str) -> Result<(), TransformError> {
        let bindings = self.bindings.saturating_add(1);
        let bytes = self
            .bytes
            .checked_add(prefix.len())
            .and_then(|bytes| bytes.checked_add(uri.len()))
            .unwrap_or(usize::MAX);
        if bindings > self.max_bindings {
            return Err(transform_resource_limit(
                crate::policy::resource_name::XPATH_NAMESPACE_BINDINGS,
                self.max_bindings,
                bindings,
            ));
        }
        if bytes > self.max_bytes {
            return Err(transform_resource_limit(
                crate::policy::resource_name::XPATH_NAMESPACE_BYTES,
                self.max_bytes,
                bytes,
            ));
        }
        self.bindings = bindings;
        self.bytes = bytes;
        Ok(())
    }
}

pub(crate) fn collect_xpath_namespaces_with_resources(
    xpath_node: Node<'_, '_>,
    resources: &crate::policy::ResourcePolicy,
) -> Result<BTreeMap<String, String>, TransformError> {
    collect_xpath_namespaces_with_limits(
        xpath_node,
        resources.max_xpath_namespace_bindings,
        resources.max_xpath_namespace_bytes,
    )
}

fn collect_xpath_namespaces_with_limits(
    xpath_node: Node<'_, '_>,
    max_bindings: usize,
    max_bytes: usize,
) -> Result<BTreeMap<String, String>, TransformError> {
    let mut budget = XPathNamespaceBudget::with_limits(max_bindings, max_bytes);
    for namespace in xpath_node.namespaces() {
        if let Some(prefix) = namespace.name() {
            budget.charge(prefix, namespace.uri())?;
        }
    }
    Ok(xpath_node
        .namespaces()
        .filter_map(|namespace| {
            namespace
                .name()
                .map(|prefix| (prefix.to_owned(), namespace.uri().to_owned()))
        })
        .collect())
}

#[cfg(feature = "xmldsig-sign")]
pub(crate) fn validate_xpath_namespace_budget_with_resources(
    transforms: &[Transform],
    inherited_namespace: Option<(&str, &str)>,
    resources: &crate::policy::ResourcePolicy,
) -> Result<(), TransformError> {
    validate_xpath_namespace_budget_with_limits(
        transforms,
        inherited_namespace,
        resources.max_xpath_namespace_bindings,
        resources.max_xpath_namespace_bytes,
    )
}

#[cfg(feature = "xmldsig-sign")]
fn validate_xpath_namespace_budget_with_limits(
    transforms: &[Transform],
    inherited_namespace: Option<(&str, &str)>,
    max_bindings: usize,
    max_bytes: usize,
) -> Result<(), TransformError> {
    let validate_expression = |xpath: &XPathExpression| {
        let mut budget = XPathNamespaceBudget::with_limits(max_bindings, max_bytes);
        for (prefix, uri) in xpath.namespaces() {
            budget.charge(prefix, uri)?;
        }
        if let Some((prefix, uri)) = inherited_namespace
            && !xpath.namespaces().contains_key(prefix)
        {
            budget.charge(prefix, uri)?;
        }
        Ok::<(), TransformError>(())
    };
    for transform in transforms {
        match transform {
            Transform::XpathExcludeAllSignatures => {
                let xpath = XPathExpression::new(ENVELOPED_SIGNATURE_XPATH_EXPR)
                    .with_namespace(ENVELOPED_SIGNATURE_XPATH_PREFIX, XMLDSIG_NS);
                validate_expression(&xpath)?;
            }
            Transform::XPath(xpath) => validate_expression(xpath)?,
            Transform::XPathFilter2(filters) => {
                for filter in filters {
                    validate_expression(filter.xpath())?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parse the `PrefixList` attribute from an `<ec:InclusiveNamespaces>` child
/// element, if present.
///
/// Per the [Exclusive C14N spec](https://www.w3.org/TR/xml-exc-c14n/#def-InclusiveNamespaces-PrefixList),
/// the element MUST be in the `http://www.w3.org/2001/10/xml-exc-c14n#` namespace.
/// Elements with the same local name but a different namespace are ignored.
///
/// Returns `Ok(None)` if no `<InclusiveNamespaces>` child is present, and
/// `Err` for a second one or one without `PrefixList` that `absent` refuses.
///
/// The element is typically:
/// ```xml
/// <ec:InclusiveNamespaces
///     xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#"
///     PrefixList="ds saml #default"/>
/// ```
fn parse_inclusive_prefixes<'a, S: ParseStorage<'a>>(
    transform_node: Node<'a, 'a>,
    absent: crate::policy::AbsentPrefixList,
    scratch: &S,
) -> Result<Option<&'a str>, TransformError> {
    let mut prefixes = None;
    for child in transform_node.children() {
        if child.is_element() {
            let tag = child.tag_name();
            if tag.name() == "InclusiveNamespaces" && tag.namespace() == Some(EXCLUSIVE_C14N_NS_URI)
            {
                // Exclusive C14N section 4 defines one InclusiveNamespaces
                // parameter; a second one would otherwise be dropped unread.
                if prefixes.is_some() {
                    return Err(scratch.unsupported(format_args!(
                        "more than one <InclusiveNamespaces> parameter"
                    )));
                }
                scratch.charge(child.attributes().len())?;
                // The DTD declares only the unqualified PrefixList, so one in
                // a namespace is no PrefixList; the policy decides its absence.
                let list = absent
                    .prefix_list(child.attribute("PrefixList"))
                    .ok_or_else(|| {
                        scratch.unsupported(format_args!(
                            "missing PrefixList attribute on <InclusiveNamespaces>"
                        ))
                    })?;
                prefixes = Some(list);
            }
        }
    }
    Ok(prefixes)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests use trusted XML fixtures")]
#[expect(
    clippy::expect_used,
    reason = "the XML fixtures and chains these tests run are valid; an unexpected outcome is the test's failure"
)]
mod tests {
    #[test]
    fn scoped_empty_transform_pays_for_parameter_text_validation() {
        // Base64 has no parameters, but deciding that whitespace-only content
        // is ignorable still scans attacker-controlled text in the current query.
        use structured_asn1::memory::{Memory, MemoryAccount};
        let cost = |padding: usize| {
            let xml = format!(
                "<Transforms xmlns='{XMLDSIG_NS}'><Transform Algorithm='{BASE64_TRANSFORM_URI}'>{}</Transform></Transforms>",
                " ".repeat(padding)
            );
            let document = Document::parse(&xml).expect("fixed whitespace parameter XML");
            let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 20)));
            let chain = parse_reference_transforms_in(
                document.root_element(),
                XMLDSIG_NS,
                &mut XPathSignatureParseBudget::default(),
                &crate::c14n::scratch::Accounted(&work),
            )
            .expect("whitespace does not add a Base64 parameter");
            assert!(matches!(&*chain, [parameters::OriginalInstruction::Base64]));
            drop(chain);
            assert_eq!(work.used(), 0);
            work.work_used()
        };
        assert!(cost(1024) >= cost(1) + 1023);
    }

    #[test]
    fn scoped_transform_chain_admits_capacity_before_parameter_parsing() {
        // Even a parameterless instruction owns one chain entry. Refusal must
        // precede parsing the deliberately malformed XPath nested in that entry.
        use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
        let document = Document::parse(concat!(
            "<Transforms xmlns='http://www.w3.org/2000/09/xmldsig#'>",
            "<Transform Algorithm='http://www.w3.org/TR/1999/REC-xpath-19991116'>",
            "<XPath>invalid(</XPath></Transform></Transforms>"
        ))
        .expect("fixed parameter XML");
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(0, 1 << 20)));
        let result = parse_reference_transforms_in(
            document.root_element(),
            XMLDSIG_NS,
            &mut XPathSignatureParseBudget::default(),
            &crate::c14n::scratch::Accounted(&work),
        );
        assert!(matches!(
            result,
            Err(TransformError::C14n(
                crate::c14n::C14nError::SharedExecution(MemoryError::LimitExceeded)
            ))
        ));
        assert_eq!(work.used(), 0);
    }

    #[test]
    fn scoped_transform_chain_retains_its_actual_capacity() {
        // Native and current-query construction share grammar and order. Only
        // current-query storage retains a capacity charge until the chain drops.
        use structured_asn1::memory::{Memory, MemoryAccount};
        let document = Document::parse(concat!(
            "<Transforms xmlns='http://www.w3.org/2000/09/xmldsig#'>",
            "<Transform Algorithm='http://www.w3.org/2000/09/xmldsig#enveloped-signature'/>",
            "<Transform Algorithm='http://www.w3.org/2000/09/xmldsig#base64'/>",
            "</Transforms>"
        ))
        .expect("fixed parameter XML");
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 20)));
        let chain = parse_reference_transforms_in(
            document.root_element(),
            XMLDSIG_NS,
            &mut XPathSignatureParseBudget::default(),
            &crate::c14n::scratch::Accounted(&work),
        )
        .expect("admitted chain");
        let native = parse_transforms(document.root_element()).expect("native chain");
        assert!(
            chain
                .iter()
                .map(Instruction::algorithm_uri)
                .eq(native.iter().map(Transform::algorithm_uri))
        );
        assert!(work.used() >= 2 * std::mem::size_of_val(&chain[0]));
        drop(chain);
        assert_eq!(work.used(), 0);
    }

    #[test]
    fn optimized_xpath_scan_admits_current_work_even_without_a_signature() {
        // A no-match scan still visits every source node. It must not become
        // free just because no subtree reaches the separately paid retain pass.
        use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
        let document = Document::parse("<root><a/><b/></root>").expect("fixed XML");
        let work = Memory::new(std::sync::Arc::new(MemoryAccount::new(1 << 20, 1 << 20)));
        let budget = TransformExecutionBudget::default();
        let nodes = Projection::accounted_subtree(
            document.root(),
            true,
            &budget.node_set_materialization,
            &work,
        )
        .expect("initial projection fits");
        let remaining = document.descendants().len() - 1;
        work.charge_work((work.work_remaining() - remaining) as u64)
            .expect("leave one fewer scan unit");
        let scratch = crate::c14n::scratch::Accounted(&work);
        let context = TransformExecutionContext {
            document: None,
            scratch: &scratch,
            options: TransformOptions::default(),
            budget: &budget,
            state: &budget.state,
            xml_parse: budget.xml_parse_work(),
            source_has_signature: false,
            resource_base: None,
        };
        let result = apply_transform_with_context(
            document.root_element(),
            &Transform::XpathExcludeAllSignatures,
            ExecutionData::Nodes(nodes),
            None,
            &context,
        );
        assert!(matches!(
            result,
            Err(TransformError::C14n(
                crate::c14n::C14nError::SharedExecution(MemoryError::WorkExceeded)
            ))
        ));
        assert_eq!(work.used(), 0);
    }

    #[test]
    fn binary_xml_adapter_preserves_typed_encoding_cause() {
        // The adapter must move the decoder's original error, not allocate a
        // formatted diagnostic and erase its machine-readable failure class.
        let error = map_transform_xml_decode_error(
            crate::encoding::XmlEncodingError::InvalidBytes("UTF-8"),
        );
        assert!(matches!(
            error,
            TransformError::XmlParse(XmlDocumentError::Encoding(
                crate::encoding::XmlEncodingError::InvalidBytes("UTF-8")
            ))
        ));
    }

    #[test]
    fn terminal_callback_receives_final_nodes_before_c14n_materialization() {
        use crate::c14n::C14nMode;
        // A final explicit C14N transform must reach the terminal consumer as
        // nodes plus its actual algorithm, without first producing a whole Vec.
        // A consumer error is preserved rather than converted to a digest result.
        #[derive(Debug)]
        enum TerminalError {
            Processing(TransformError),
            Refused(&'static str),
        }
        impl From<TransformError> for TerminalError {
            fn from(error: TransformError) -> Self {
                Self::Processing(error)
            }
        }
        struct RefusingTerminal;
        impl TransformTerminal<Native> for RefusingTerminal {
            type Output = ();
            type Error = TerminalError;
            fn finish<D: DomStorage>(
                self,
                data: ExecutionData<'_, Native, D>,
                explicit: Option<(&C14nAlgorithm, Option<&str>)>,
                _: &TransformExecutionBudget,
            ) -> Result<(), TerminalError> {
                assert!(data.nodes().is_some());
                assert_eq!(explicit.unwrap().0.mode(), C14nMode::Exclusive1_0);
                Err(TerminalError::Refused("original terminal cause"))
            }
        }
        let document = Document::parse("<root/>").unwrap();
        let budget = TransformExecutionBudget::default();
        let context = TransformExecutionContext {
            document: None,
            scratch: &Native,
            options: TransformOptions::default(),
            budget: &budget,
            state: &budget.state,
            xml_parse: budget.xml_parse_work(),
            source_has_signature: true,
            resource_base: None,
        };
        let algorithm = C14nAlgorithm::new(C14nMode::Exclusive1_0, false);
        let result: Result<TransformChainOutput<()>, TerminalError> =
            execute_transform_chain::<true, _, _, _, _, _, _>(
                document.root_element(),
                ChainStep::untracked(
                    Some(document.root_element()),
                    TransformData::NodeSet(
                        NodeSet::entire_document_with_comments(&document).unwrap(),
                    )
                    .into(),
                ),
                &[Transform::C14n(algorithm)],
                None,
                &context,
                RefusingTerminal,
            );
        match result {
            Err(TerminalError::Refused(cause)) => assert_eq!(cause, "original terminal cause"),
            Err(TerminalError::Processing(error)) => panic!("unexpected processing error: {error}"),
            Ok(_) => panic!("terminal refusal was ignored"),
        }
    }

    use super::*;
    use crate::xml::dom::Document;
    use crate::xmldsig::NodeSet;

    fn assert_resource_limit(error: &TransformError, expected_resource: &'static str) {
        assert!(
            matches!(
                error,
                TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                    resource,
                    maximum,
                    actual,
                }) if *resource == expected_resource && actual > maximum
            ),
            "unexpected error: {error:?}"
        );
    }

    // ── Enveloped transform ──────────────────────────────────────────

    #[test]
    fn enveloped_excludes_signature_subtree() {
        // Simulates a SAML-like document with an enveloped signature
        let xml = r#"<root>
            <data>hello</data>
            <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                <SignedInfo><Reference URI=""/></SignedInfo>
                <SignatureValue>abc</SignatureValue>
            </Signature>
        </root>"#;
        let doc = Document::parse(xml).unwrap();

        // Find the Signature element
        let sig_node = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Signature")
            .unwrap();

        // Start with entire document without comments (empty URI)
        let node_set = NodeSet::entire_document_without_comments(&doc).unwrap();
        let data = TransformData::NodeSet(node_set);

        // Apply enveloped transform
        let result = apply_transform(sig_node, &Transform::Enveloped, data).unwrap();
        let node_set = result.into_node_set().unwrap();

        // Root and data should be in the set
        assert!(node_set.contains(doc.root_element()));
        let data_elem = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "data")
            .unwrap();
        assert!(node_set.contains(data_elem));

        // Signature and its children should be excluded
        assert!(
            !node_set.contains(sig_node),
            "Signature element should be excluded"
        );
        let signed_info = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "SignedInfo")
            .unwrap();
        assert!(
            !node_set.contains(signed_info),
            "SignedInfo (child of Signature) should be excluded"
        );
    }

    #[test]
    fn enveloped_requires_node_set_input() {
        let xml = "<root/>";
        let doc = Document::parse(xml).unwrap();
        // Binary input should fail with TypeMismatch
        let data = TransformData::Binary(vec![1, 2, 3]);
        let result = apply_transform(doc.root_element(), &Transform::Enveloped, data);
        assert!(result.is_err());
        match result.unwrap_err() {
            TransformError::TypeMismatch { expected, got } => {
                assert_eq!(expected, "NodeSet");
                assert_eq!(got, "Binary");
            }
            other => panic!("expected TypeMismatch, got: {other:?}"),
        }
    }

    #[test]
    fn enveloped_rejects_cross_document_signature_node() {
        // Signature node from a different Document must be rejected,
        // not silently used to exclude wrong subtree.
        let xml = r#"<Root><Signature Id="sig"/></Root>"#;
        let doc1 = Document::parse(xml).unwrap();
        let doc2 = Document::parse(xml).unwrap();

        // NodeSet from doc1, Signature node from doc2
        let node_set = NodeSet::entire_document_without_comments(&doc1).unwrap();
        let input = TransformData::NodeSet(node_set);
        let sig_from_doc2 = doc2
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Signature")
            .unwrap();

        let result = apply_transform(sig_from_doc2, &Transform::Enveloped, input);
        assert!(matches!(
            result,
            Err(TransformError::CrossDocumentSignatureNode)
        ));
    }

    // ── C14N transform ───────────────────────────────────────────────

    #[test]
    fn c14n_transform_produces_bytes() {
        let xml = r#"<root b="2" a="1"><child/></root>"#;
        let doc = Document::parse(xml).unwrap();

        let node_set = NodeSet::entire_document_without_comments(&doc).unwrap();
        let data = TransformData::NodeSet(node_set);

        let algo =
            C14nAlgorithm::from_uri("http://www.w3.org/TR/2001/REC-xml-c14n-20010315").unwrap();
        let result = apply_transform(doc.root_element(), &Transform::C14n(algo), data).unwrap();

        let bytes = result.into_binary().unwrap();
        let output = String::from_utf8(bytes).unwrap();
        // Attributes sorted, empty element expanded
        assert_eq!(output, r#"<root a="1" b="2"><child></child></root>"#);
    }

    #[test]
    fn c14n_transform_requires_node_set() {
        let xml = "<root/>";
        let doc = Document::parse(xml).unwrap();

        let algo =
            C14nAlgorithm::from_uri("http://www.w3.org/TR/2001/REC-xml-c14n-20010315").unwrap();
        let data = TransformData::Binary(vec![1, 2, 3]);
        let result = apply_transform(doc.root_element(), &Transform::C14n(algo), data);

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            TransformError::TypeMismatch { .. }
        ));
    }

    #[test]
    fn c14n_1_1_uses_the_compiled_xml_base_policy() {
        // The operation's compiled resource policy must govern C14N 1.1
        // fixup as well as external Reference and RetrievalMethod resolution.
        let document = Document::parse(
            r#"<root xml:base="one/"><parent xml:base="two/"><leaf/></parent></root>"#,
        )
        .unwrap();
        let leaf = document
            .descendants()
            .find(|node| node.has_tag_name("leaf"))
            .unwrap();
        let resources = crate::policy::ResourcePolicy {
            max_xml_base_components: 1,
            ..crate::policy::ResourcePolicy::default()
        };
        let budget = TransformExecutionBudget::from_resources(&resources);
        let algorithm = C14nAlgorithm::new(crate::c14n::C14nMode::Inclusive1_1, false);

        let error = execute_transforms_with_options_and_budget(
            document.root_element(),
            TransformData::NodeSet(NodeSet::subtree(leaf).unwrap()),
            &[Transform::C14n(algorithm)],
            TransformOptions::default(),
            &budget,
        )
        .expect_err("C14N must use the operation's XML Base component limit");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_BASE_COMPONENTS,
                maximum: 1,
                actual: 2
            })
        ));
    }

    // ── Base64 transform ────────────────────────────────────────────

    #[test]
    fn base64_transform_decodes_binary_with_xml_whitespace() {
        // XML line wrapping is insignificant to the standard transform.
        let doc = Document::parse("<root/>").unwrap();
        let input = TransformData::Binary(b" SGV\tsbG8=\r\n".to_vec());

        let result = apply_transform(doc.root_element(), &Transform::Base64Decode, input).unwrap();

        assert_eq!(result.into_binary().unwrap(), b"Hello");
    }

    #[test]
    fn base64_transform_concatenates_only_selected_text_nodes_in_document_order() {
        // Tags, comments, and processing instructions must not enter the
        // encoded octet stream; descendant text remains in document order.
        let xml = r#"<root><Data ID="payload">SGV<!-- split --><Part>sb</Part><?pi ignored?>G8=</Data></root>"#;
        let doc = Document::parse(xml).unwrap();
        let data = doc
            .descendants()
            .find(|node| node.attribute("ID") == Some("payload"))
            .unwrap();
        let input = TransformData::NodeSet(NodeSet::subtree(data).unwrap());

        let result = apply_transform(data, &Transform::Base64Decode, input).unwrap();

        assert_eq!(result.into_binary().unwrap(), b"Hello");
    }

    #[test]
    fn base64_transform_omits_text_excluded_from_the_node_set() {
        // A prior node-set transform can remove a subtree. Its text must not
        // be resurrected while converting the remaining node set to octets.
        let xml = "<root>SGV<Excluded>QUJD</Excluded>sbG8=</root>";
        let doc = Document::parse(xml).unwrap();
        let excluded = doc
            .descendants()
            .find(|node| node.has_tag_name("Excluded"))
            .unwrap();
        let mut nodes = NodeSet::subtree(doc.root_element()).unwrap();
        nodes.exclude_subtree(excluded);

        let result = apply_transform(
            doc.root_element(),
            &Transform::Base64Decode,
            TransformData::NodeSet(nodes),
        )
        .unwrap();

        assert_eq!(result.into_binary().unwrap(), b"Hello");
    }

    #[test]
    fn base64_transform_ignores_rfc2045_non_alphabet_bytes() {
        let doc = Document::parse("<root/>").unwrap();
        let input = TransformData::Binary(b"SGVs!\xFFbG8=".to_vec());

        let result = apply_transform(doc.root_element(), &Transform::Base64Decode, input).unwrap();

        assert_eq!(result.into_binary().unwrap(), b"Hello");
    }

    #[test]
    fn base64_refusal_retains_typed_decoder_cause() {
        // Malformed input must not allocate a diagnostic String merely to
        // discard the backend's original, fixed-size decoding failure.
        let doc = Document::parse("<root/>").unwrap();
        let error = apply_transform(
            doc.root_element(),
            &Transform::Base64Decode,
            TransformData::Binary(b"SGVsbG8===".to_vec()),
        )
        .unwrap_err();
        assert!(matches!(error, TransformError::Base64(_)));
        assert!(
            core::error::Error::source(&error)
                .and_then(|cause| cause.downcast_ref::<structured_base64::Base64Error>())
                .is_some()
        );
    }

    #[test]
    fn base64_transform_rejects_invalid_padding() {
        let doc = Document::parse("<root/>").unwrap();
        let result = apply_transform(
            doc.root_element(),
            &Transform::Base64Decode,
            TransformData::Binary(b"SGVsbG8===".to_vec()),
        );

        assert!(matches!(result, Err(TransformError::Base64(_))));
    }

    #[test]
    fn base64_transform_locates_excess_padding_instead_of_a_short_buffer() {
        // RFC 4648 section 4: a quantum carries at most two pad characters.
        // The output is sized for that quantum, so an extra `=` is reported
        // at its offset, as the streaming digest decoder reports it.
        let doc = Document::parse("<root/>").unwrap();
        for (input, offset) in [(&b"===="[..], 0), (b"Q===", 1), (b"QUJD====", 4)] {
            let result = apply_transform(
                doc.root_element(),
                &Transform::Base64Decode,
                TransformData::Binary(input.to_vec()),
            );
            assert!(
                matches!(
                    result,
                    Err(TransformError::Base64(structured_base64::Base64Error::InvalidByte(
                        at, b'='
                    ))) if at == offset
                ),
                "{input:?}: {result:?}"
            );
        }
    }

    #[test]
    fn base64_transform_locates_failures_in_the_unfiltered_input() {
        // RFC 2045 section 6.8 filtering removes bytes before decoding; the
        // reported offset still counts them, as the streaming decoder does.
        let doc = Document::parse("<root/>").unwrap();
        for (input, expected) in [
            (
                &b" \n=AAA"[..],
                structured_base64::Base64Error::InvalidByte(2, b'='),
            ),
            (
                b"Q R==",
                structured_base64::Base64Error::InvalidLastSymbol(2, b'R'),
            ),
            (
                b"QUJD Q\n",
                structured_base64::Base64Error::InvalidLength(7),
            ),
        ] {
            let result = apply_transform(
                doc.root_element(),
                &Transform::Base64Decode,
                TransformData::Binary(input.to_vec()),
            );
            assert!(
                matches!(result, Err(TransformError::Base64(error)) if error == expected),
                "{input:?}: {result:?}"
            );
        }
    }

    #[test]
    fn base64_transform_accepts_empty_input() {
        let doc = Document::parse("<root/>").unwrap();
        let result = apply_transform(
            doc.root_element(),
            &Transform::Base64Decode,
            TransformData::Binary(Vec::new()),
        )
        .unwrap();

        assert_eq!(result.into_binary().unwrap(), b"");
    }

    #[test]
    fn base64_transform_rejects_oversized_raw_binary_before_normalization() {
        // XML whitespace does not reach the normalized buffer, but scanning an
        // unbounded whitespace-only reference is still attacker-controlled work.
        let doc = Document::parse("<root/>").unwrap();
        let input = TransformData::Binary(vec![b' '; MAX_BASE64_TRANSFORM_INPUT_BYTES + 1]);

        let result = apply_transform(doc.root_element(), &Transform::Base64Decode, input);

        assert!(matches!(
            result,
            Err(TransformError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::BASE64_TRANSFORM_INPUT_BYTES,
                    maximum: MAX_BASE64_TRANSFORM_INPUT_BYTES,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn base64_transform_rejects_node_set_that_decodes_past_output_budget() {
        // The output limit must be checked before the decoder allocates a
        // second buffer beside the normalized encoded text.
        let encoded_len = MAX_BASE64_TRANSFORM_OUTPUT_BYTES.div_ceil(3) * 4 + 4;
        let xml = format!("<root>{}</root>", "A".repeat(encoded_len));
        let doc = Document::parse(&xml).unwrap();
        let input = TransformData::NodeSet(NodeSet::subtree(doc.root_element()).unwrap());

        let result = apply_transform(doc.root_element(), &Transform::Base64Decode, input);

        assert!(matches!(
            result,
            Err(TransformError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::BASE64_TRANSFORM_OUTPUT_BYTES,
                    maximum: MAX_BASE64_TRANSFORM_OUTPUT_BYTES,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn base64_transform_handles_highly_fragmented_node_set_input() {
        // Comments can split an untrusted payload into thousands of tiny text
        // nodes. Normalization must retain linear allocation behavior while
        // preserving document-order concatenation.
        let expected = vec![0x42_u8; 3 * 1_024];
        let encoded = crate::base64::encode(&expected);
        let mut xml = String::from("<root>");
        for byte in encoded.bytes() {
            xml.push(char::from(byte));
            xml.push_str("<!-- split -->");
        }
        xml.push_str("</root>");
        let doc = Document::parse(&xml).unwrap();
        let input = TransformData::NodeSet(NodeSet::subtree(doc.root_element()).unwrap());

        let result = apply_transform(doc.root_element(), &Transform::Base64Decode, input).unwrap();

        assert_eq!(result.into_binary().unwrap(), expected);
    }

    #[test]
    fn pipeline_rejects_cumulative_base64_input_past_budget() {
        // Each transform is individually under 16 MiB, but charging only the
        // current input permits one reference chain to exceed the total bound.
        let doc = Document::parse("<root/>").unwrap();
        let inner = vec![b'A'; MAX_BASE64_TRANSFORM_OUTPUT_BYTES];
        let outer = crate::base64::encode(&inner);
        let transforms = [Transform::Base64Decode, Transform::Base64Decode];

        let result = execute_transforms(
            doc.root_element(),
            TransformData::Binary(outer.into_bytes()),
            &transforms,
        );

        assert!(matches!(
            result,
            Err(TransformError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::BASE64_TRANSFORM_INPUT_BYTES,
                    maximum: MAX_BASE64_TRANSFORM_INPUT_BYTES,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn operation_rejects_cumulative_base64_output_past_budget() {
        // Separate references share one operation budget. Each decoded value
        // fits alone, but their cumulative output must not reuse the allowance.
        let doc = Document::parse("<root/>").unwrap();
        let resources = crate::policy::ResourcePolicy {
            max_base64_transform_input_bytes: 8,
            max_base64_transform_output_bytes: 1,
            ..crate::policy::ResourcePolicy::default()
        };
        let budget = TransformExecutionBudget::from_resources(&resources);

        let first = apply_transform_with_options(
            doc.root_element(),
            &Transform::Base64Decode,
            TransformData::Binary(b"YQ==".to_vec()),
            TransformOptions::default(),
            &budget,
        )
        .expect("the first one-byte output must fit");
        assert_eq!(first.into_binary().unwrap(), b"a");

        let error = apply_transform_with_options(
            doc.root_element(),
            &Transform::Base64Decode,
            TransformData::Binary(b"Yg==".to_vec()),
            TransformOptions::default(),
            &budget,
        )
        .expect_err("the second output must exceed the cumulative allowance");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::BASE64_TRANSFORM_OUTPUT_BYTES,
                maximum: 1,
                actual: 2,
            })
        ));
    }

    #[test]
    fn pipeline_rejects_unbounded_programmatic_transform_chain() {
        // The public executor is a trust boundary too: callers can bypass XML
        // parsing and must not be able to create an arbitrarily deep recursion.
        let doc = Document::parse("<root/>").unwrap();
        let transforms = vec![Transform::Base64Decode; 65];

        let result = execute_transforms(
            doc.root_element(),
            TransformData::Binary(Vec::new()),
            &transforms,
        );

        assert!(matches!(
            result,
            Err(TransformError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::REFERENCE_TRANSFORMS,
                    maximum: MAX_TRANSFORMS_PER_REFERENCE,
                    ..
                }
            ))
        ));
    }

    // ── Pipeline execution ───────────────────────────────────────────

    #[test]
    fn byte_budgets_remain_exhausted_after_overflow() {
        // An overflow is a terminal state: callers must not be able to recover
        // budget by following a rejected large charge with a smaller one.
        let c14n = C14nOutputBudget::default();
        assert!(c14n.charge(MAX_C14N_OUTPUT_BYTES + 1).is_err());
        assert!(c14n.charge(1).is_err());

        let base64 = Base64WorkBudget::default();
        assert!(
            base64
                .charge_input(MAX_BASE64_TRANSFORM_INPUT_BYTES + 1)
                .is_err()
        );
        assert!(base64.charge_input(1).is_err());
    }

    #[test]
    fn pipeline_rejects_cumulative_c14n_output() {
        // Each C14N result fits independently, but reparsing a binary result for
        // another C14N transform must charge the same pipeline-wide byte meter.
        let xml = format!("<root>{}</root>", "x".repeat(4_096));
        let document = Document::parse(&xml).unwrap();
        let algorithm =
            C14nAlgorithm::from_uri("http://www.w3.org/TR/2001/REC-xml-c14n-20010315").unwrap();
        let transforms = vec![
            Transform::C14n(algorithm.clone()),
            Transform::C14n(algorithm),
        ];
        let one_output = execute_transforms(
            document.root_element(),
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&document).unwrap()),
            &transforms[..1],
        )
        .expect("one canonicalization must succeed")
        .len();
        let limit = one_output * 2 - 1;

        let result = execute_transforms_with_options_and_budget(
            document.root_element(),
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&document).unwrap()),
            &transforms,
            TransformOptions::default(),
            &TransformExecutionBudget::with_c14n_limit(limit),
        );

        assert!(matches!(
            result,
            Err(TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::CANONICALIZED_BYTES,
                maximum,
                ..
            })) if maximum == limit
        ));
    }

    #[test]
    fn binary_to_node_set_adapter_uses_shared_materialization_budget() {
        // A binary transform result can be reparsed before a later node-set
        // transform. That internal adapter must not bypass the signature-wide
        // owned-string budget enforced by ordinary URI dereference.
        let signature_document = Document::parse("<Signature/>").unwrap();
        let budget = TransformExecutionBudget::with_node_set_materialization_limit(1);
        let transforms = [Transform::XPath(XPathExpression::new("true()"))];

        let error = execute_transforms_with_options_and_budget(
            signature_document.root_element(),
            TransformData::Binary(b"<root xmlns:n=\"urn:namespace\"/>".to_vec()),
            &transforms,
            TransformOptions::default(),
            &budget,
        )
        .expect_err("the binary adapter must charge cloned namespace strings");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::NODE_SET_CUMULATIVE_OWNED_STRING_BYTES,
                ..
            })
        ));
    }

    #[test]
    fn binary_to_node_set_adapter_preserves_decoded_document_limit() {
        // A compact single-byte XML resource can expand when decoded to UTF-8. That expansion
        // remains a document resource-limit failure rather than becoming a parser diagnostic.
        let signature_document = Document::parse("<Signature/>").unwrap();
        let xml = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><root>\xe9\xe9</root>";
        let resources = crate::policy::ResourcePolicy {
            max_xml_document_bytes: xml.len(),
            ..crate::policy::ResourcePolicy::default()
        };
        let budget = TransformExecutionBudget::from_resources(&resources);
        let transforms = [Transform::XPath(XPathExpression::new("true()"))];

        let error = execute_transforms_with_options_and_budget(
            signature_document.root_element(),
            TransformData::Binary(xml.to_vec()),
            &transforms,
            TransformOptions::default(),
            &budget,
        )
        .expect_err("decoded XML expansion must retain resource-limit classification");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_DOCUMENT,
                maximum,
                actual,
            }) if maximum == xml.len() && actual > maximum
        ));
    }

    #[test]
    fn binary_adapter_gates_decode_even_when_input_is_malformed() {
        // Failed decoding is operation work too; denial must precede UTF-16 traversal/allocation.
        let signature_document = Document::parse("<Signature/>").unwrap();
        let resources = crate::policy::ResourcePolicy {
            max_xml_parse_work_bytes: 0,
            ..crate::policy::ResourcePolicy::default()
        };
        let budget = TransformExecutionBudget::from_resources(&resources);
        let error = execute_transforms_with_options_and_budget(
            signature_document.root_element(),
            TransformData::Binary(vec![0xff, 0xfe, 0x00, 0xd8]),
            &[Transform::XPath(XPathExpression::new("true()"))],
            TransformOptions::default(),
            &budget,
        )
        .expect_err("zero work must reject before malformed decoding");
        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_PARSE_WORK_BYTES,
                maximum: 0,
                ..
            })
        ));
    }

    #[test]
    fn recursive_binary_adapters_share_xml_parse_work() {
        // Binary-to-node-set adaptation can recur across references and nested
        // transform execution. Each decoded document must consume the same
        // operation meter rather than receiving a parser-local allowance.
        let signature_document = Document::parse("<Signature/>").unwrap();
        let xml = b"<root/>";
        let parser_passes = crate::document::selected_parser_passes();
        // Encoded-byte decoding precedes all decoded-text parser passes, even for UTF-8.
        let adapter_work = xml.len() * (1 + parser_passes);
        let resources = crate::policy::ResourcePolicy {
            max_xml_parse_work_bytes: adapter_work,
            ..crate::policy::ResourcePolicy::default()
        };
        let budget = TransformExecutionBudget::from_resources(&resources);
        let transforms = [Transform::XPath(XPathExpression::new("true()"))];

        execute_transforms_with_options_and_budget(
            signature_document.root_element(),
            TransformData::Binary(xml.to_vec()),
            &transforms,
            TransformOptions::default(),
            &budget,
        )
        .expect("the first adapter parse must consume the exact allowance");
        let error = execute_transforms_with_options_and_budget(
            signature_document.root_element(),
            TransformData::Binary(xml.to_vec()),
            &transforms,
            TransformOptions::default(),
            &budget,
        )
        .expect_err("the second adapter parse must inherit exhausted work");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_PARSE_WORK_BYTES,
                maximum,
                actual,
            }) if maximum == adapter_work
                && actual == adapter_work + xml.len()
        ));
    }

    #[test]
    fn binary_to_node_set_adapter_bounds_external_xml_nodes_during_parse() {
        // The parser must reject a dense external XML resource before allocating
        // an unbounded semantic DOM arena or beginning XPath materialization.
        let signature_document = Document::parse("<Signature/>").unwrap();
        let xml = format!(
            "<root>{}</root>",
            "<n/>".repeat(XML_DOCUMENT_NODE_CEILING as usize + 1),
        );
        let transforms = [Transform::XPath(XPathExpression::new("true()"))];

        execute_transforms(
            signature_document.root_element(),
            TransformData::Binary(b"<root><n/></root>".to_vec()),
            &transforms,
        )
        .expect("external XML below the node ceiling must parse and transform");

        let error = execute_transforms(
            signature_document.root_element(),
            TransformData::Binary(xml.into_bytes()),
            &transforms,
        )
        .expect_err("external XML exceeding the node ceiling must fail during parse");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_NODES,
                ..
            })
        ));
    }

    #[test]
    fn binary_to_node_set_adapter_enforces_operation_depth() {
        // Transform-produced XML is a fresh untrusted document and must use
        // the same depth snapshot as the signature document's initial parse.
        let signature_document = Document::parse("<Signature/>").unwrap();
        let resources = crate::policy::ResourcePolicy {
            max_xml_depth: 2,
            ..crate::policy::ResourcePolicy::default()
        };
        let budget = TransformExecutionBudget::from_resources(&resources);
        let transforms = [Transform::XPath(XPathExpression::new("true()"))];

        let error = execute_transforms_with_options_and_budget(
            signature_document.root_element(),
            TransformData::Binary(b"<root><child><leaf/></child></root>".to_vec()),
            &transforms,
            TransformOptions::default(),
            &budget,
        )
        .expect_err("over-depth transform XML must be rejected before XPath");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_DEPTH,
                maximum: 2,
                actual: 3,
            })
        ));
    }

    #[test]
    fn binary_to_node_set_adapter_enforces_operation_namespace_limit() {
        // Transform-produced XML is reparsed under the same compiled namespace-binding policy as
        // the operation's initial document; the hard parser ceiling must not replace that limit.
        let signature_document = Document::parse("<Signature/>").unwrap();
        let resources = crate::policy::ResourcePolicy {
            max_xml_namespace_bindings: 1,
            ..crate::policy::ResourcePolicy::default()
        };
        let budget = TransformExecutionBudget::from_resources(&resources);
        let transforms = [Transform::XPath(XPathExpression::new("true()"))];

        let error = execute_transforms_with_options_and_budget(
            signature_document.root_element(),
            TransformData::Binary(b"<root xmlns:a=\"urn:a\" xmlns:b=\"urn:b\"/>".to_vec()),
            &transforms,
            TransformOptions::default(),
            &budget,
        )
        .expect_err("detached XML must inherit the operation namespace-binding limit");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_NAMESPACE_BINDINGS,
                maximum: 1,
                actual: 2,
            })
        ));
    }

    #[test]
    fn xpath_projection_uses_shared_materialization_budget() {
        // XPath projects exact attribute and namespace identities back into a
        // fresh NodeSet. Those owned keys must consume the same budget as URI
        // dereference and binary adapters.
        let document = Document::parse("<root attribute=\"value\"/>").unwrap();
        let budget = TransformExecutionBudget::with_node_set_materialization_limit(1);
        let transforms = [Transform::XPath(XPathExpression::new("true()"))];

        let error = execute_transforms_with_options_and_budget(
            document.root_element(),
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&document).unwrap()),
            &transforms,
            TransformOptions::default(),
            &budget,
        )
        .expect_err("XPath projection must charge cloned attribute names");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::NODE_SET_CUMULATIVE_OWNED_STRING_BYTES,
                ..
            })
        ));
    }

    #[test]
    fn explicit_and_implicit_c14n_stop_at_the_execution_ceiling() {
        // Both routes must use the bounded serializer. A post-serialization
        // charge would return the same error but only after retaining all bytes.
        let xml = format!("<root>{}</root>", "x".repeat(4_096));
        let document = Document::parse(&xml).unwrap();
        let nodes = || {
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&document).unwrap())
        };
        let algorithm =
            C14nAlgorithm::from_uri("http://www.w3.org/TR/2001/REC-xml-c14n-20010315").unwrap();

        for transforms in [&[][..], &[Transform::C14n(algorithm)][..]] {
            let error = execute_transforms_with_options_and_budget(
                document.root_element(),
                nodes(),
                transforms,
                TransformOptions::default(),
                &TransformExecutionBudget::with_c14n_limit(64),
            )
            .expect_err("canonicalization must stop at the execution ceiling");

            assert!(matches!(
                error,
                TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::CANONICALIZED_BYTES,
                    maximum: 64,
                    ..
                })
            ));
        }
    }

    #[test]
    fn execution_budget_bounds_c14n_output_across_references() {
        // Each Reference remains below the signature-wide output ceiling, but
        // signing and verification share one execution budget. Repeating the
        // same C14N work across References must not reset that meter.
        let xml = format!("<root>{}</root>", "x".repeat(4_096));
        let document = Document::parse(&xml).unwrap();
        let algorithm =
            C14nAlgorithm::from_uri("http://www.w3.org/TR/2001/REC-xml-c14n-20010315").unwrap();
        let transforms = [Transform::C14n(algorithm)];
        let input = || {
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&document).unwrap())
        };
        let one_output = execute_transforms(document.root_element(), input(), &transforms)
            .expect("one canonicalization must succeed")
            .len();
        let limit = one_output * 2 - 1;
        let execution_budget = TransformExecutionBudget::with_c14n_limit(limit);

        execute_transforms_with_options_and_budget(
            document.root_element(),
            input(),
            &transforms,
            TransformOptions::default(),
            &execution_budget,
        )
        .expect("the first Reference must fit the cumulative C14N output budget");
        let result = execute_transforms_with_options_and_budget(
            document.root_element(),
            input(),
            &transforms,
            TransformOptions::default(),
            &execution_budget,
        );

        assert!(matches!(
            result,
            Err(TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::CANONICALIZED_BYTES,
                maximum,
                ..
            })) if maximum == limit
        ));
    }

    #[test]
    fn execution_budget_bounds_repeated_node_set_exclusions() {
        // Repeating an exclusion over a large node set must consume one shared
        // signature budget instead of permitting references to multiply full-set scans.
        let document =
            Document::parse("<root><payload/><Signature><Object/></Signature></root>").unwrap();
        let signature = document
            .descendants()
            .find(|node| node.has_tag_name("Signature"))
            .unwrap();
        let input = || NodeSet::entire_document_with_comments(&document).unwrap();
        let entries_per_exclusion = input().len();
        let budget = TransformExecutionBudget::with_node_filter_limit(
            entries_per_exclusion.saturating_mul(2).saturating_sub(1),
        );

        execute_transforms_with_options_and_budget(
            signature,
            TransformData::NodeSet(input()),
            &[Transform::Enveloped],
            TransformOptions::default(),
            &budget,
        )
        .expect("the first reference exclusion must fit the shared budget");
        let result = execute_transforms_with_options_and_budget(
            signature,
            TransformData::NodeSet(input()),
            &[Transform::Enveloped],
            TransformOptions::default(),
            &budget,
        );

        assert!(
            matches!(
                result,
                Err(TransformError::Policy(
                    crate::policy::PolicyViolation::ResourceLimit {
                        resource: crate::policy::resource_name::NODE_SET_FILTER_WORK,
                        ..
                    }
                ))
            ),
            "the second reference exclusion must exhaust the shared budget"
        );
    }

    #[test]
    fn xpath_node_set_operations_consume_filter_work_budget() {
        // XPath evaluation and node-set filtering are separate costs. A policy
        // that denies filtering must stop both XPath forms before they project,
        // intersect, subtract, or union their results.
        let document = Document::parse("<root><keep/><drop/></root>").unwrap();
        let transforms = [
            Transform::XPath(XPathExpression::new("true()")),
            Transform::XPathFilter2(vec![XPathFilter::new(
                XPathFilterOperation::Intersect,
                XPathExpression::new("//*"),
            )]),
        ];

        for transform in transforms {
            let resources = crate::policy::ResourcePolicy {
                max_node_set_filter_work: 0,
                ..crate::policy::ResourcePolicy::default()
            };
            let budget = TransformExecutionBudget::from_resources(&resources);
            let input = NodeSet::entire_document_without_comments(&document)
                .map(TransformData::NodeSet)
                .unwrap();
            let error = execute_transforms_with_options_and_budget(
                document.root_element(),
                input,
                &[transform],
                TransformOptions::default(),
                &budget,
            )
            .expect_err("zero filter-work policy must deny XPath node-set operations");

            assert!(matches!(
                error,
                TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::NODE_SET_FILTER_WORK,
                    maximum: 0,
                    ..
                })
            ));
        }
    }

    #[test]
    fn optimized_exclusion_consumes_xpath_execution_budgets() {
        // Recognizing the standard expression is an optimization, not a policy
        // bypass: its per-node predicate still consumes XPath contexts and work.
        let document = Document::parse(
            r#"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><value/><ds:Signature/></root>"#,
        )
        .unwrap();

        for resource in [
            crate::policy::resource_name::XPATH_CONTEXT_EVALUATIONS,
            crate::policy::resource_name::XPATH_EVALUATION_WORK,
        ] {
            let resources = if resource == crate::policy::resource_name::XPATH_CONTEXT_EVALUATIONS {
                crate::policy::ResourcePolicy {
                    max_xpath_context_evaluations: 0,
                    ..crate::policy::ResourcePolicy::default()
                }
            } else {
                crate::policy::ResourcePolicy {
                    max_xpath_evaluation_work: 0,
                    ..crate::policy::ResourcePolicy::default()
                }
            };
            let budget = TransformExecutionBudget::from_resources(&resources);
            let input = NodeSet::entire_document_without_comments(&document)
                .map(TransformData::NodeSet)
                .unwrap();
            let error = execute_transforms_with_options_and_budget(
                document.root_element(),
                input,
                &[Transform::XpathExcludeAllSignatures],
                TransformOptions::default(),
                &budget,
            )
            .expect_err("optimized XPath must obey execution budgets");

            assert!(matches!(
                error,
                TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                    resource: actual,
                    maximum: 0,
                    ..
                }) if actual == resource
            ));
        }
    }

    #[test]
    fn optimized_exclusion_charges_document_scan_and_each_filter_pass() {
        // A fragment input can be much smaller than its owning document. The
        // optimized XPath still scans that document and filters the fragment
        // once for every matching Signature, so neither cost may use only the
        // fragment cardinality.
        let document = Document::parse(
            r#"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><payload><value/></payload><padding/><ds:Signature/><ds:Signature/></root>"#,
        )
        .unwrap();
        let payload = document
            .descendants()
            .find(|node| node.has_tag_name("payload"))
            .unwrap();
        let input = || NodeSet::subtree(payload).unwrap();
        let fragment_entries = input().len();

        for resource in [
            crate::policy::resource_name::XPATH_EVALUATION_WORK,
            crate::policy::resource_name::NODE_SET_FILTER_WORK,
        ] {
            let resources = if resource == crate::policy::resource_name::XPATH_EVALUATION_WORK {
                crate::policy::ResourcePolicy {
                    max_xpath_evaluation_work: fragment_entries,
                    ..crate::policy::ResourcePolicy::default()
                }
            } else {
                crate::policy::ResourcePolicy {
                    max_node_set_filter_work: fragment_entries,
                    ..crate::policy::ResourcePolicy::default()
                }
            };
            let budget = TransformExecutionBudget::from_resources(&resources);
            let error = execute_transforms_with_options_and_budget(
                document.root_element(),
                TransformData::NodeSet(input()),
                &[Transform::XpathExcludeAllSignatures],
                TransformOptions::default(),
                &budget,
            )
            .expect_err("document-sized optimized XPath work must exceed the fragment budget");

            assert_resource_limit(&error, resource);
        }
    }

    #[test]
    fn filter2_charges_document_sized_set_operations() {
        // Filter 2 starts from a whole-document result even when dereferencing
        // selected a tiny fragment. Charge the set actually traversed by each
        // operation rather than the incoming fragment alone.
        let document =
            Document::parse("<root><payload><value/></payload><outside/><outside/></root>")
                .unwrap();
        let payload = document
            .descendants()
            .find(|node| node.has_tag_name("payload"))
            .unwrap();
        let input = NodeSet::subtree(payload).unwrap();
        let resources = crate::policy::ResourcePolicy {
            max_node_set_filter_work: input.len(),
            ..crate::policy::ResourcePolicy::default()
        };
        let budget = TransformExecutionBudget::from_resources(&resources);
        let transform = Transform::XPathFilter2(vec![XPathFilter::new(
            XPathFilterOperation::Intersect,
            XPathExpression::new("//*"),
        )]);

        let error = execute_transforms_with_options_and_budget(
            document.root_element(),
            TransformData::NodeSet(input),
            &[transform],
            TransformOptions::default(),
            &budget,
        )
        .expect_err("Filter 2 must charge document-sized set operations");

        assert_resource_limit(&error, crate::policy::resource_name::NODE_SET_FILTER_WORK);
    }

    #[test]
    fn execution_budget_bounds_implicit_c14n_across_references() {
        // References ending in node sets use implicit C14N 1.0. That terminal
        // coercion must share the same signature-wide byte ceiling as explicit
        // canonicalization transforms.
        let xml = format!("<root>{}</root>", "x".repeat(4_096));
        let document = Document::parse(&xml).unwrap();
        let input = || {
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&document).unwrap())
        };
        let one_output = execute_transforms(document.root_element(), input(), &[])
            .expect("one implicit canonicalization must succeed")
            .len();
        let limit = one_output * 3 - 1;
        let execution_budget = TransformExecutionBudget::with_c14n_limit(limit);

        for _ in 0..2 {
            execute_transforms_with_options_and_budget(
                document.root_element(),
                input(),
                &[],
                TransformOptions::default(),
                &execution_budget,
            )
            .expect("two implicit C14N outputs must fit the shared budget");
        }
        let result = execute_transforms_with_options_and_budget(
            document.root_element(),
            input(),
            &[],
            TransformOptions::default(),
            &execution_budget,
        );

        assert!(matches!(
            result,
            Err(TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::CANONICALIZED_BYTES,
                maximum,
                ..
            })) if maximum == limit
        ));
    }

    #[test]
    fn pipeline_enveloped_then_c14n() {
        // Standard SAML transform chain: enveloped-signature → exc-c14n
        let xml = r#"<root xmlns:ns="http://example.com" b="2" a="1">
            <data>hello</data>
            <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
                <SignedInfo/>
                <SignatureValue>abc</SignatureValue>
            </Signature>
        </root>"#;
        let doc = Document::parse(xml).unwrap();

        let sig_node = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Signature")
            .unwrap();

        let initial =
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&doc).unwrap());
        let transforms = vec![
            Transform::Enveloped,
            Transform::C14n(
                C14nAlgorithm::from_uri("http://www.w3.org/2001/10/xml-exc-c14n#").unwrap(),
            ),
        ];

        let result = execute_transforms(sig_node, initial, &transforms).unwrap();

        let output = String::from_utf8(result).unwrap();
        // Signature subtree should be gone; attributes sorted
        assert!(!output.contains("Signature"));
        assert!(!output.contains("SignedInfo"));
        assert!(!output.contains("SignatureValue"));
        assert!(output.contains("<data>hello</data>"));
    }

    #[test]
    fn pipeline_c14n_then_enveloped_remaps_the_exact_signature() {
        // Reparsing canonical octets creates a new Document. The adapter must
        // preserve which Signature owns this transform rather than removing an
        // arbitrary signature or rejecting the new node set as cross-document.
        let xml = r#"<root>
            <Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="other"/>
            <data>hello</data>
            <Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="owner"/>
        </root>"#;
        let document = Document::parse(xml).unwrap();
        let signature = document
            .descendants()
            .find(|node| node.attribute("Id") == Some("owner"))
            .unwrap();
        let initial =
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&document).unwrap());
        let transforms = vec![
            Transform::C14n(
                C14nAlgorithm::from_uri("http://www.w3.org/TR/2001/REC-xml-c14n-20010315").unwrap(),
            ),
            Transform::Enveloped,
        ];

        let output = execute_transforms(signature, initial, &transforms).unwrap();
        let output = String::from_utf8(output).unwrap();

        assert!(output.contains("Id=\"other\""));
        assert!(!output.contains("Id=\"owner\""));
        assert!(output.contains("<data>hello</data>"));
    }

    #[test]
    fn pipeline_remaps_signature_after_xpath_removes_an_earlier_sibling() {
        // The identity of the owning Signature must survive canonicalization;
        // its source-tree sibling index is not stable after XPath filtering.
        let xml = r#"<root>
            <Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="other"/>
            <discard/>
            <Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="owner"/>
        </root>"#;
        let document = Document::parse(xml).unwrap();
        let signature = document
            .descendants()
            .find(|node| node.attribute("Id") == Some("owner"))
            .unwrap();
        let initial =
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&document).unwrap());
        let transforms = vec![
            Transform::XPath(XPathExpression::new("not(self::discard)")),
            Transform::C14n(
                C14nAlgorithm::from_uri("http://www.w3.org/TR/2001/REC-xml-c14n-20010315").unwrap(),
            ),
            Transform::Enveloped,
        ];

        let output = execute_transforms(signature, initial, &transforms).unwrap();
        let output = String::from_utf8(output).unwrap();

        assert!(output.contains("Id=\"other\""));
        assert!(!output.contains("Id=\"owner\""));
        assert!(!output.contains("discard"));
    }

    #[cfg(feature = "xmldsig-sign")]
    #[test]
    fn dependency_tracking_retains_structurally_excluded_nodes_for_later_xpath() {
        // A structural XPath may hide a mutable node from the current set, but
        // a later XPath still evaluates against the full source document.
        let document = Document::parse(
            r"<root><Signature><Object><Manifest><DigestValue>pending</DigestValue></Manifest></Object></Signature></root>",
        )
        .unwrap();
        let signature = document
            .descendants()
            .find(|node| node.tag_name().name() == "Signature")
            .unwrap();
        let manifest = document
            .descendants()
            .find(|node| node.tag_name().name() == "Manifest")
            .unwrap();
        let digest_text = document
            .descendants()
            .find(|node| node.is_text() && node.text() == Some("pending"))
            .unwrap();
        let transforms = [
            Transform::XPath(XPathExpression::new("not(ancestor-or-self::DigestValue)")),
            Transform::XPath(XPathExpression::new(
                "string-length(string(//DigestValue)) >= 0",
            )),
        ];

        let output = execute_transforms_with_dependency_nodes(
            signature,
            TransformData::NodeSet(NodeSet::subtree(manifest).unwrap()),
            &transforms,
            TransformOptions::default(),
            &TransformExecutionBudget::default(),
            vec![(7, digest_text.id())],
            None,
        )
        .unwrap();

        assert_eq!(output.dependencies, Set::from_iter([7]));
    }

    #[cfg(feature = "xmldsig-sign")]
    #[test]
    fn dependency_tracking_discards_dormant_nodes_at_binary_boundary() {
        // C14N serializes only the current node set. A later XPath reparses
        // those bytes and cannot recover a tracked source node outside it.
        let document = Document::parse(
            r"<root><DigestValue>external</DigestValue><Signature><payload>value</payload></Signature></root>",
        )
        .unwrap();
        let signature = document
            .descendants()
            .find(|node| node.tag_name().name() == "Signature")
            .unwrap();
        let digest_text = document
            .descendants()
            .find(|node| node.is_text() && node.text() == Some("external"))
            .unwrap();
        let transforms = [
            Transform::C14n(
                C14nAlgorithm::from_uri("http://www.w3.org/TR/2001/REC-xml-c14n-20010315").unwrap(),
            ),
            Transform::XPath(XPathExpression::new(
                "string-length(string(//DigestValue)) >= 0",
            )),
        ];

        let output = execute_transforms_with_dependency_nodes(
            signature,
            TransformData::NodeSet(NodeSet::subtree(signature).unwrap()),
            &transforms,
            TransformOptions::default(),
            &TransformExecutionBudget::default(),
            vec![(11, digest_text.id())],
            None,
        )
        .unwrap();

        assert!(output.dependencies.is_empty());
    }

    #[test]
    fn pipeline_enveloped_rejects_foreign_base64_document() {
        // A binary-producing transform may replace the source document rather
        // than serialize it. The enveloped transform must not carry the source
        // Signature identity into that unrelated decoded document; §6.6.4
        // forbids applying Enveloped to it, rather than returning a no-op.
        let source = Document::parse(
            r#"<root><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/></root>"#,
        )
        .unwrap();
        let signature = source
            .descendants()
            .find(|node| node.tag_name().name() == "Signature")
            .unwrap();
        let encoded = crate::base64::encode(b"<payload>ok</payload>");
        let transforms = vec![
            Transform::Base64Decode,
            Transform::XPath(XPathExpression::new("true()")),
            Transform::Enveloped,
        ];

        let result = execute_transforms(
            signature,
            TransformData::Binary(encoded.into()),
            &transforms,
        );

        assert!(matches!(
            result,
            Err(TransformError::CrossDocumentSignatureNode)
        ));
    }

    #[test]
    fn pipeline_no_transforms_applies_default_c14n() {
        // No explicit transforms → pipeline falls back to inclusive C14N 1.0
        let xml = r#"<root b="2" a="1"><child/></root>"#;
        let doc = Document::parse(xml).unwrap();

        let initial =
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&doc).unwrap());
        let result = execute_transforms(doc.root_element(), initial, &[]).unwrap();

        let output = String::from_utf8(result).unwrap();
        assert_eq!(output, r#"<root a="1" b="2"><child></child></root>"#);
    }

    #[test]
    fn pipeline_binary_passthrough() {
        // If initial data is already binary (unusual, but spec-compliant)
        // and no transforms, returns bytes directly
        let xml = "<root/>";
        let doc = Document::parse(xml).unwrap();

        let initial = TransformData::Binary(b"raw bytes".to_vec());
        let result = execute_transforms(doc.root_element(), initial, &[]).unwrap();

        assert_eq!(result, b"raw bytes");
    }

    // ── Nested signatures ────────────────────────────────────────────

    #[test]
    fn enveloped_only_excludes_own_signature() {
        // Two real <Signature> elements: enveloped transform should only
        // exclude the specific one being verified, not the other.
        let xml = r#"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <data>hello</data>
            <ds:Signature Id="sig-other">
                <ds:SignedInfo><ds:Reference URI=""/></ds:SignedInfo>
            </ds:Signature>
            <ds:Signature Id="sig-target">
                <ds:SignedInfo><ds:Reference URI=""/></ds:SignedInfo>
            </ds:Signature>
        </root>"#;
        let doc = Document::parse(xml).unwrap();

        // We are verifying sig-target, not sig-other
        let sig_node = doc
            .descendants()
            .find(|n| n.is_element() && n.attribute("Id") == Some("sig-target"))
            .unwrap();

        let node_set = NodeSet::entire_document_without_comments(&doc).unwrap();
        let data = TransformData::NodeSet(node_set);

        let result = apply_transform(sig_node, &Transform::Enveloped, data).unwrap();
        let node_set = result.into_node_set().unwrap();

        // sig-other should still be in the set
        let sig_other = doc
            .descendants()
            .find(|n| n.is_element() && n.attribute("Id") == Some("sig-other"))
            .unwrap();
        assert!(
            node_set.contains(sig_other),
            "other Signature elements should NOT be excluded"
        );

        // Signature should be excluded
        assert!(
            !node_set.contains(sig_node),
            "the specific Signature being verified should be excluded"
        );
    }

    // ── parse_transforms ─────────────────────────────────────────────

    #[test]
    fn parse_transforms_enveloped_and_exc_c14n() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
            <Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();
        let transforms_node = doc.root_element();

        let chain = parse_transforms(transforms_node).unwrap();
        assert_eq!(chain.len(), 2);
        assert!(matches!(chain[0], Transform::Enveloped));
        assert!(matches!(chain[1], Transform::C14n(_)));
    }

    #[test]
    fn parse_transforms_rejects_unbounded_chain() {
        // Signed XML is untrusted input; reject excess transforms before
        // constructing a chain that would consume one stack frame per entry.
        let entries = format!(r#"<Transform Algorithm="{BASE64_TRANSFORM_URI}"/>"#).repeat(65);
        let xml = format!(r#"<Transforms xmlns="{XMLDSIG_NS}">{entries}</Transforms>"#);
        let doc = Document::parse(&xml).unwrap();

        assert!(matches!(
            parse_transforms(doc.root_element()),
            Err(TransformError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::REFERENCE_TRANSFORMS,
                    maximum: MAX_TRANSFORMS_PER_REFERENCE,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn parse_transforms_accepts_parameterless_base64() {
        let xml = format!(
            r#"<Transforms xmlns="{XMLDSIG_NS}"><Transform Algorithm="{BASE64_TRANSFORM_URI}">
            </Transform></Transforms>"#
        );
        let doc = Document::parse(&xml).unwrap();

        let chain = parse_transforms(doc.root_element()).unwrap();

        assert_eq!(chain.len(), 1);
        assert!(matches!(chain[0], Transform::Base64Decode));
    }

    #[test]
    fn parse_transforms_rejects_base64_parameters() {
        for parameter in ["<Parameter/>", "unexpected", "\u{00A0}"] {
            let xml = format!(
                r#"<Transforms xmlns="{XMLDSIG_NS}"><Transform Algorithm="{BASE64_TRANSFORM_URI}">{parameter}</Transform></Transforms>"#
            );
            let doc = Document::parse(&xml).unwrap();

            let result = parse_transforms(doc.root_element());

            assert!(matches!(
                result,
                Err(TransformError::UnsupportedTransform(_))
            ));
        }
    }

    #[test]
    fn parse_transforms_rejects_non_xpath_boundary_whitespace() {
        // XPath 1.0 S excludes NBSP, so parser-level trimming must not turn
        // this malformed signed expression into a conforming `true()` call.
        let xml = format!(
            r#"<Transforms xmlns="{XMLDSIG_NS}"><Transform Algorithm="{XPATH_TRANSFORM_URI}"><XPath> true()</XPath></Transform></Transforms>"#
        );
        let doc = Document::parse(&xml).unwrap();

        let result = parse_transforms(doc.root_element());

        assert!(matches!(result, Err(TransformError::XPath(_))));
    }

    #[test]
    fn parse_transforms_with_inclusive_prefixes() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#"
                                xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#">
            <Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">
                <ec:InclusiveNamespaces PrefixList="ds saml #default"/>
            </Transform>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();
        let transforms_node = doc.root_element();

        let chain = parse_transforms(transforms_node).unwrap();
        assert_eq!(chain.len(), 1);
        match &chain[0] {
            Transform::C14n(algo) => {
                assert!(algo.inclusive_prefixes().contains("ds"));
                assert!(algo.inclusive_prefixes().contains("saml"));
                assert!(algo.inclusive_prefixes().contains("")); // #default
            }
            other => panic!("expected C14n, got: {other:?}"),
        }
    }

    #[test]
    fn parse_transforms_ignores_wrong_ns_inclusive_namespaces() {
        // InclusiveNamespaces in a foreign namespace should be ignored —
        // only elements in http://www.w3.org/2001/10/xml-exc-c14n# are valid.
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">
                <InclusiveNamespaces xmlns="http://example.com/fake"
                                     PrefixList="attacker-controlled"/>
            </Transform>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let chain = parse_transforms(doc.root_element()).unwrap();
        assert_eq!(chain.len(), 1);
        match &chain[0] {
            Transform::C14n(algo) => {
                // PrefixList from wrong namespace should NOT be honoured
                assert!(
                    algo.inclusive_prefixes().is_empty(),
                    "should ignore InclusiveNamespaces in wrong namespace"
                );
            }
            other => panic!("expected C14n, got: {other:?}"),
        }
    }

    #[test]
    fn parse_transforms_rejects_a_second_inclusive_namespaces() {
        // Exclusive C14N section 4 defines one InclusiveNamespaces parameter:
        // a second one is refused rather than its PrefixList dropped, while
        // the first alone reads.
        let chain = |second: &str| {
            let xml = format!(
                "<Transforms xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
                 xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\">\
                 <Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">\
                 <ec:InclusiveNamespaces PrefixList=\"\"/>{second}</Transform></Transforms>"
            );
            let doc = Document::parse(&xml).unwrap();
            parse_transforms(doc.root_element()).map(|chain| chain.len())
        };
        assert_eq!(chain("").expect("one parameter reads"), 1);
        match chain("<ec:InclusiveNamespaces PrefixList=\"a\"/>") {
            Err(TransformError::UnsupportedTransform(reason)) => {
                assert!(reason.contains("more than one"), "{reason}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn parse_transforms_missing_prefix_list_follows_the_xml_policy() {
        // The Exclusive C14N DTD declares only an unqualified PrefixList,
        // #REQUIRED: InclusiveNamespaces without it, or with a namespaced
        // PrefixList only, is refused by default and names no prefix under
        // `AbsentPrefixList::NoPrefix`, as libxmlsec1 reads it.
        // https://www.w3.org/TR/2002/REC-xml-exc-c14n-20020718/#def-InclusiveNamespaces-PrefixList
        let no_prefix = crate::policy::XmlInputPolicy {
            absent_prefix_list: crate::policy::AbsentPrefixList::NoPrefix,
            ..crate::policy::XmlInputPolicy::default()
        };
        for inclusive in [
            "<ec:InclusiveNamespaces/>",
            "<ec:InclusiveNamespaces xmlns:p=\"urn:p\" p:PrefixList=\"a\"/>",
        ] {
            let xml = format!(
                "<Transforms xmlns=\"http://www.w3.org/2000/09/xmldsig#\" \
                 xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\">\
                 <Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">\
                 {inclusive}</Transform></Transforms>"
            );
            let doc = Document::parse(&xml).unwrap();
            assert!(
                matches!(
                    parse_transforms(doc.root_element()),
                    Err(TransformError::UnsupportedTransform(_))
                ),
                "{inclusive}"
            );
            let mut budget = XPathSignatureParseBudget::from_resources(
                &crate::policy::ResourcePolicy::default(),
                no_prefix,
                crate::policy::XsltStylesheetSemantics::default(),
            );
            let chain =
                parse_transforms_with_budget(doc.root_element(), &mut budget).expect(inclusive);
            match &chain[0] {
                Transform::C14n(algo) => {
                    assert!(algo.inclusive_prefixes().is_empty(), "{inclusive}");
                }
                other => panic!("expected C14n, got: {other:?}"),
            }
        }
    }

    #[test]
    fn parse_transforms_unsupported_algorithm() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://example.com/unknown"/>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let result = parse_transforms(doc.root_element());
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            TransformError::UnsupportedTransform(_)
        ));
    }

    #[test]
    fn parse_transforms_missing_algorithm() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform/>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let result = parse_transforms(doc.root_element());
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            TransformError::UnsupportedTransform(_)
        ));
    }

    #[test]
    fn parse_transforms_empty() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#"/>"#;
        let doc = Document::parse(xml).unwrap();

        let chain = parse_transforms(doc.root_element()).unwrap();
        assert_eq!(chain, Vec::<Transform>::new());
    }

    #[test]
    fn parse_transforms_accepts_enveloped_compat_xpath() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                <XPath xmlns:dsig="http://www.w3.org/2000/09/xmldsig#">
                    not(ancestor-or-self::dsig:Signature)
                </XPath>
            </Transform>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let chain = parse_transforms(doc.root_element()).unwrap();
        assert_eq!(chain.len(), 1);
        assert!(matches!(chain[0], Transform::XpathExcludeAllSignatures));
    }

    #[test]
    fn parse_transforms_accepts_general_xpath_expressions() {
        // XPath 1.0 is no longer restricted to the historical enveloped-
        // signature compatibility expression.
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                <XPath>self::node()</XPath>
            </Transform>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let result = parse_transforms(doc.root_element()).unwrap();
        assert!(matches!(result.as_slice(), [Transform::XPath(_)]));
    }

    #[test]
    fn parse_xpath_transform_ignores_comments_and_processing_instructions() {
        // Comments and PIs are not transform parameters and may surround the
        // required XPath element in an otherwise valid signature.
        let xml = format!(
            r#"<Transforms xmlns="{XMLDSIG_NS}"><Transform Algorithm="{XPATH_TRANSFORM_URI}"><!-- before --><?probe value?><XPath>true()</XPath><!-- after --><?done?></Transform></Transforms>"#
        );
        let doc = Document::parse(&xml).unwrap();

        let transforms = parse_transforms(doc.root_element()).unwrap();

        assert!(matches!(transforms.as_slice(), [Transform::XPath(_)]));
    }

    #[test]
    fn parse_filter2_transform_ignores_comments_and_processing_instructions() {
        // Filter 2.0 has the same XML comment/PI treatment while retaining its
        // stricter element and attribute grammar.
        let xml = format!(
            r#"<Transforms xmlns="{XMLDSIG_NS}"><Transform Algorithm="{XPATH_FILTER2_TRANSFORM_URI}"><!-- before --><?probe value?><XPath xmlns="{XPATH_FILTER2_TRANSFORM_URI}" Filter="intersect">/root</XPath><!-- after --><?done?></Transform></Transforms>"#
        );
        let doc = Document::parse(&xml).unwrap();

        let transforms = parse_transforms(doc.root_element()).unwrap();

        assert!(matches!(
            transforms.as_slice(),
            [Transform::XPathFilter2(filters)] if filters.len() == 1
        ));
    }

    #[test]
    fn parse_transforms_bounds_raw_xpath_parameter_text() {
        // Trimming must not let an untrusted parameter force allocation of an
        // otherwise bounded expression-sized buffer.
        let padding = " ".repeat(MAX_XPATH_EXPRESSION_BYTES);
        let xml = format!(
            r#"<Transforms xmlns="{XMLDSIG_NS}"><Transform Algorithm="{XPATH_TRANSFORM_URI}"><XPath>{padding}true()</XPath></Transform></Transforms>"#
        );
        let doc = Document::parse(&xml).unwrap();

        let error = parse_transforms(doc.root_element())
            .expect_err("raw XPath parameter text must obey the expression bound");

        assert!(matches!(
            error,
            TransformError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XPATH_EXPRESSION_BYTES,
                maximum: MAX_XPATH_EXPRESSION_BYTES,
                ..
            })
        ));
    }

    #[test]
    fn xpath_namespace_limits_apply_to_each_expression() {
        // Namespace ceilings describe one compiled expression, while expression
        // count remains shared across the complete signature operation.
        let xml = format!(
            r#"<Transforms xmlns="{XMLDSIG_NS}">
                <Transform Algorithm="{XPATH_TRANSFORM_URI}">
                    <XPath xmlns:a="urn:a">a:item</XPath>
                </Transform>
                <Transform Algorithm="{XPATH_TRANSFORM_URI}">
                    <XPath xmlns:b="urn:b">b:item</XPath>
                </Transform>
            </Transforms>"#
        );
        let doc = Document::parse(&xml).unwrap();
        let resources = crate::policy::ResourcePolicy {
            max_xpath_namespace_bindings: 1,
            ..crate::policy::ResourcePolicy::default()
        };
        let mut budget = XPathSignatureParseBudget::from_resources(
            &resources,
            crate::policy::XmlInputPolicy::default(),
            crate::policy::XsltStylesheetSemantics::default(),
        );

        let transforms = parse_transforms_with_budget(doc.root_element(), &mut budget)
            .expect("each XPath independently satisfies the one-binding ceiling");

        assert_eq!(transforms.len(), 2);
    }

    #[test]
    fn parse_transforms_applies_namespace_storage_limit_per_expression() {
        // Repeated expressions may each consume the configured per-expression
        // allowance without being charged for bindings copied into their peers.
        let declarations = (0..32)
            .map(|index| {
                format!(
                    "xmlns:n{index}=\"urn:namespace:{index}:{}\"",
                    "x".repeat(64)
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        let filters = format!(
            r#"<XPath xmlns="{XPATH_FILTER2_TRANSFORM_URI}" Filter="intersect">true()</XPath>"#
        )
        .repeat(MAX_XPATH_FILTERS);
        let xml = format!(
            r#"<Transforms xmlns="{XMLDSIG_NS}" {declarations}><Transform Algorithm="{XPATH_FILTER2_TRANSFORM_URI}">{filters}</Transform></Transforms>"#
        );
        let doc = Document::parse(&xml).unwrap();

        let transforms = parse_transforms(doc.root_element())
            .expect("each expression remains below its namespace storage ceiling");

        assert!(matches!(
            transforms.as_slice(),
            [Transform::XPathFilter2(filters)] if filters.len() == MAX_XPATH_FILTERS
        ));
    }

    #[test]
    fn parse_transforms_rejects_xpath_in_wrong_namespace() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                <foo:XPath xmlns:foo="http://example.com/ns">
                    not(ancestor-or-self::dsig:Signature)
                </foo:XPath>
            </Transform>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let result = parse_transforms(doc.root_element());
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), TransformError::XPath(_)));
    }

    #[test]
    fn parse_transforms_preserves_nonstandard_prefix_bindings() {
        // A prefix URI is expression data. Binding `dsig` to another namespace
        // is valid XPath and must select that namespace rather than being
        // rewritten to XMLDSig by the parser.
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                <XPath xmlns:dsig="http://example.com/not-xmldsig">
                    not(ancestor-or-self::dsig:Signature)
                </XPath>
            </Transform>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let result = parse_transforms(doc.root_element()).unwrap();
        let [Transform::XPath(xpath)] = result.as_slice() else {
            panic!("expected general XPath transform");
        };
        assert_eq!(
            xpath.namespaces().get("dsig").map(String::as_str),
            Some("http://example.com/not-xmldsig")
        );
    }

    #[test]
    fn parse_transforms_rejects_xpath_with_internal_whitespace_mutation() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                <XPath xmlns:dsig="http://www.w3.org/2000/09/xmldsig#">
                    not(ancestor-or-self::dsig:Signa ture)
                </XPath>
            </Transform>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let result = parse_transforms(doc.root_element());
        assert!(matches!(result.unwrap_err(), TransformError::XPath(_)));
    }

    #[test]
    fn parse_transforms_rejects_multiple_xpath_children() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                <XPath xmlns:dsig="http://www.w3.org/2000/09/xmldsig#">
                    not(ancestor-or-self::dsig:Signature)
                </XPath>
                <XPath xmlns:dsig="http://www.w3.org/2000/09/xmldsig#">
                    not(ancestor-or-self::dsig:Signature)
                </XPath>
            </Transform>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let result = parse_transforms(doc.root_element());
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), TransformError::XPath(_)));
    }

    #[test]
    fn parse_transforms_rejects_non_xpath_element_children() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                <XPath xmlns:dsig="http://www.w3.org/2000/09/xmldsig#">
                    not(ancestor-or-self::dsig:Signature)
                </XPath>
                <Extra/>
            </Transform>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let result = parse_transforms(doc.root_element());
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), TransformError::XPath(_)));
    }

    #[test]
    fn parse_transforms_rejects_malformed_xpath_filter2_parameters() {
        // Filter 2.0 has a deliberately narrow parameter grammar. Rejecting
        // malformed variants prevents an unsupported parameter from being
        // silently ignored while computing security-sensitive digest input.
        for parameter in [
            r#"<XPath xmlns="http://www.w3.org/2002/06/xmldsig-filter2">//Data</XPath>"#,
            r#"<XPath xmlns="http://www.w3.org/2002/06/xmldsig-filter2" Filter="exclude">//Data</XPath>"#,
            r#"<XPath xmlns="urn:wrong" Filter="intersect">//Data</XPath>"#,
            r#"<XPath xmlns="http://www.w3.org/2002/06/xmldsig-filter2" Filter="intersect" Extra="value">//Data</XPath>"#,
        ] {
            let xml = format!(
                r#"<Transforms xmlns="{XMLDSIG_NS}"><Transform Algorithm="{XPATH_FILTER2_TRANSFORM_URI}">{parameter}</Transform></Transforms>"#
            );
            let doc = Document::parse(&xml).unwrap();

            let result = parse_transforms(doc.root_element());

            assert!(matches!(result, Err(TransformError::XPath(_))));
        }
    }

    #[test]
    fn parse_transforms_rejects_empty_xpath_filter2_sequence() {
        // A no-op empty filter list is not a valid Filter 2.0 transform and
        // must not be accepted as though the transform were absent.
        let xml = format!(
            r#"<Transforms xmlns="{XMLDSIG_NS}"><Transform Algorithm="{XPATH_FILTER2_TRANSFORM_URI}"/></Transforms>"#
        );
        let doc = Document::parse(&xml).unwrap();

        let result = parse_transforms(doc.root_element());

        assert!(matches!(result, Err(TransformError::XPath(_))));
    }

    #[test]
    fn parse_transform_chain_hashes_xpath_document_once() {
        // Every parsed XPath stores the same document provenance. A maximal
        // Filter 2.0 list must not rescan and hash the complete XML per entry.
        let filters = format!(
            r#"<XPath xmlns="{XPATH_FILTER2_TRANSFORM_URI}" Filter="intersect">true()</XPath>"#
        )
        .repeat(MAX_XPATH_FILTERS);
        let transform = format!(
            r#"<Transform Algorithm="{XPATH_FILTER2_TRANSFORM_URI}">{filters}</Transform>"#
        );
        let xml =
            format!(r#"<Transforms xmlns="{XMLDSIG_NS}">{transform}{transform}</Transforms>"#);
        let document = Document::parse(&xml).unwrap();

        XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(|count| count.set(0));
        let transforms = parse_transforms(document.root_element()).unwrap();
        let computations = XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(Cell::get);

        assert_eq!(transforms.len(), 2);
        assert!(transforms.iter().all(
            |transform| matches!(transform, Transform::XPathFilter2(filters) if filters.len() == MAX_XPATH_FILTERS)
        ));
        assert_eq!(
            computations, 1,
            "one parsed transform chain must hash its source document once"
        );
    }

    #[test]
    fn xpath_compat_excludes_other_signature_subtrees_too() {
        let xml = r#"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <payload>keep-me</payload>
            <ds:Signature Id="sig-1">
                <ds:SignedInfo/>
                <ds:SignatureValue>one</ds:SignatureValue>
            </ds:Signature>
            <ds:Signature Id="sig-2">
                <ds:SignedInfo/>
                <ds:SignatureValue>two</ds:SignatureValue>
            </ds:Signature>
        </root>"#;
        let doc = Document::parse(xml).unwrap();
        let signature_nodes: Vec<_> = doc
            .descendants()
            .filter(|node| {
                node.is_element()
                    && node.tag_name().name() == "Signature"
                    && node.tag_name().namespace() == Some(XMLDSIG_NS)
            })
            .collect();
        let sig_node = signature_nodes[0];

        let enveloped = execute_transforms(
            sig_node,
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&doc).unwrap()),
            &[
                Transform::Enveloped,
                Transform::C14n(C14nAlgorithm::new(
                    crate::c14n::C14nMode::Inclusive1_0,
                    false,
                )),
            ],
        )
        .unwrap();
        let xpath_compat = execute_transforms(
            sig_node,
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&doc).unwrap()),
            &[
                Transform::XpathExcludeAllSignatures,
                Transform::C14n(C14nAlgorithm::new(
                    crate::c14n::C14nMode::Inclusive1_0,
                    false,
                )),
            ],
        )
        .unwrap();

        let enveloped = String::from_utf8(enveloped).unwrap();
        let xpath_compat = String::from_utf8(xpath_compat).unwrap();

        assert!(enveloped.contains("sig-2"));
        assert!(!xpath_compat.contains("sig-1"));
        assert!(!xpath_compat.contains("sig-2"));
        assert!(xpath_compat.contains("keep-me"));
    }

    #[test]
    fn parse_transforms_inclusive_c14n_variants() {
        let xml = r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">
            <Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
            <Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"/>
            <Transform Algorithm="http://www.w3.org/2006/12/xml-c14n11"/>
        </Transforms>"#;
        let doc = Document::parse(xml).unwrap();

        let chain = parse_transforms(doc.root_element()).unwrap();
        assert_eq!(chain.len(), 3);
        // All should be C14n variants
        for t in &chain {
            assert!(matches!(t, Transform::C14n(_)));
        }
    }

    #[test]
    fn parsed_xpath_rejects_node_id_collision_from_another_document() {
        // NodeId is only a document-local index. Reusing a parsed transform
        // against another document must not let the same numeric id redirect
        // here() to an unrelated node in that document.
        let source = Document::parse(
            r#"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>count(. | here()) = 1</ds:XPath></ds:Transform></ds:Transforms></root>"#,
        )
        .unwrap();
        let transforms_node = source
            .descendants()
            .find(|node| node.has_tag_name((XMLDSIG_NS, "Transforms")))
            .unwrap();
        let transforms = parse_transforms(transforms_node).unwrap();

        let target = Document::parse(
            "<root><container><parameter><unrelated/></parameter></container></root>",
        )
        .unwrap();
        let error = execute_transforms(
            target.root_element(),
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&target).unwrap()),
            &transforms,
        )
        .expect_err("parsed here() provenance must reject another XML document");

        assert!(
            matches!(error, TransformError::XPath(ref message) if message.contains("same XML document"))
        );
    }

    #[test]
    fn transform_chain_computes_document_identity_once() {
        // Parsed here() provenance needs a content hash, but every XPath step
        // over the same live document must reuse it rather than rehashing XML.
        let document = Document::parse(
            r#"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature><ds:SignedInfo><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>count(. | here()) = 1 or true()</ds:XPath></ds:Transform><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>count(. | here()) = 1 or true()</ds:XPath></ds:Transform></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></root>"#,
        )
        .unwrap();
        let transforms_node = document
            .descendants()
            .find(|node| node.has_tag_name((XMLDSIG_NS, "Transforms")))
            .unwrap();
        let transforms = parse_transforms(transforms_node).unwrap();
        let signature = document
            .descendants()
            .find(|node| node.has_tag_name((XMLDSIG_NS, "Signature")))
            .unwrap();
        let initial = NodeSet::entire_document_without_comments(&document)
            .map(TransformData::NodeSet)
            .unwrap();

        XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(|count| count.set(0));
        execute_transforms(signature, initial, &transforms).unwrap();
        let computations = XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(Cell::get);

        assert_eq!(
            computations, 1,
            "one live document must be hashed once per chain"
        );
    }

    #[test]
    fn transform_cache_identity_does_not_cross_chain_boundaries() {
        // One operation budget may execute multiple references, but a parsed
        // document pointer is only a valid cache key while its chain is alive.
        let document = Document::parse(
            r#"<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature><ds:SignedInfo><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>true()</ds:XPath></ds:Transform></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></root>"#,
        )
        .unwrap();
        let transforms_node = document
            .descendants()
            .find(|node| node.has_tag_name((XMLDSIG_NS, "Transforms")))
            .unwrap();
        let transforms = parse_transforms(transforms_node).unwrap();
        let signature = document
            .descendants()
            .find(|node| node.has_tag_name((XMLDSIG_NS, "Signature")))
            .unwrap();
        let budget = TransformExecutionBudget::default();

        XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(|count| count.set(0));
        for _ in 0..2 {
            let initial = NodeSet::entire_document_without_comments(&document)
                .map(TransformData::NodeSet)
                .unwrap();
            execute_transforms_with_options_and_budget(
                signature,
                initial,
                &transforms,
                TransformOptions::default(),
                &budget,
            )
            .unwrap();
        }
        let computations = XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(Cell::get);

        assert_eq!(
            computations, 2,
            "each transform chain must establish a fresh document identity"
        );
    }

    #[test]
    fn transform_chain_state_keys_identity_by_document() {
        // The cache must defend its own document association rather than rely
        // exclusively on every caller remembering explicit invalidation.
        let first_document = Document::parse("<first/>").unwrap();
        let second_document = Document::parse("<second/>").unwrap();
        let state = TransformChainState::default();

        XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(|count| count.set(0));
        let first_identity = state.xpath_document_identity(&first_document);
        let second_identity = state.xpath_document_identity(&second_document);
        let computations = XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(Cell::get);

        assert_ne!(first_identity, second_identity);
        assert_eq!(
            computations, 2,
            "each distinct live document must receive its own cached identity"
        );
    }

    #[test]
    fn template_xpath_skips_document_identity_hash() {
        // Builder-created expressions have no document-local here() node IDs,
        // so provenance validation must not scan and hash the input XML.
        let document = Document::parse("<root><value/></root>").unwrap();
        let transforms = [
            Transform::XPath(XPathExpression::new("true()")),
            Transform::XPath(XPathExpression::new("true()")),
        ];
        let initial = NodeSet::entire_document_without_comments(&document)
            .map(TransformData::NodeSet)
            .unwrap();

        XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(|count| count.set(0));
        execute_transforms(document.root_element(), initial, &transforms).unwrap();
        let computations = XPATH_DOCUMENT_IDENTITY_COMPUTATIONS.with(Cell::get);

        assert_eq!(
            computations, 0,
            "XPath without parsed here() provenance must not hash XML"
        );
    }

    // ── Integration: SAML-like full pipeline ─────────────────────────

    #[test]
    fn saml_enveloped_signature_full_pipeline() {
        // Realistic SAML Response with enveloped signature
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                                     xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                                     ID="_resp1">
            <saml:Assertion ID="_assert1">
                <saml:Subject>user@example.com</saml:Subject>
            </saml:Assertion>
            <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
                <ds:SignedInfo>
                    <ds:Reference URI="">
                        <ds:Transforms>
                            <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
                        </ds:Transforms>
                    </ds:Reference>
                </ds:SignedInfo>
                <ds:SignatureValue>fakesig==</ds:SignatureValue>
            </ds:Signature>
        </samlp:Response>"#;
        let doc = Document::parse(xml).unwrap();

        // Find the Signature element
        let sig_node = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Signature")
            .unwrap();

        // Parse the transforms from the XML
        let reference = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Reference")
            .unwrap();
        let transforms_elem = reference
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "Transforms")
            .unwrap();
        let transforms = parse_transforms(transforms_elem).unwrap();
        assert_eq!(transforms.len(), 2);

        // Execute the pipeline with empty URI (entire document)
        let initial =
            TransformData::NodeSet(NodeSet::entire_document_without_comments(&doc).unwrap());
        let result = execute_transforms(sig_node, initial, &transforms).unwrap();

        let output = String::from_utf8(result).unwrap();

        // Signature subtree must be completely absent
        assert!(!output.contains("Signature"), "Signature should be removed");
        assert!(
            !output.contains("SignedInfo"),
            "SignedInfo should be removed"
        );
        assert!(
            !output.contains("SignatureValue"),
            "SignatureValue should be removed"
        );
        assert!(
            !output.contains("fakesig"),
            "signature value should be removed"
        );

        // Document content should be present and canonicalized
        assert!(output.contains("samlp:Response"));
        assert!(output.contains("saml:Assertion"));
        assert!(output.contains("user@example.com"));
    }
}
