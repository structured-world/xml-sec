use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Arc, Weak};

#[cfg(feature = "embedded")]
use crate::{sxd_xpath as sxd_xpath_no_unsafe, xml_input_shared as xml_sec_xml_input};

use super::budget::{COMPILE_RECURSION_DEPTH_CEILING, ParseWork, ensure};
use super::lexical::{
    ValidatedXPointerFragment, is_ncname, is_ncname_char, is_ncname_start, is_xml_whitespace,
    strip_xpath_attribute_axis, trim_xml_whitespace, unicode_decimal_value, xpath_string_literal,
};
use super::model::{parser_workspace_bytes, prepare_xml_frontend_bounded};
use super::resolver::decode_resource;
use super::xpath::{PreparedXPath, xpath_preparation_bytes};
use super::{
    BudgetKind, CompileBudget, Document, Error, ExpandedName, Namespace, NodeKind,
    OutputDefinition, OutputMethod, ParseBudget, ParseUsage, Reported, ResolvePurpose,
    ResolvedResource, Resolver, ResourceIdentity, Result,
};

pub(crate) const XSLT_NS: &str = "http://www.w3.org/1999/XSL/Transform";
pub(crate) const EXSLT_FUNCTIONS_NS: &str = "http://exslt.org/functions";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const SAXON_NS: &str = "http://icl.com/saxon";
const XT_NS: &str = "http://www.jclark.com/xt";
const XALAN_REDIRECT_NS: &str = "org.apache.xalan.xslt.extensions.Redirect";
const LIBXSLT_TEST_NS: &str = "http://xmlsoft.org/XSLT/";
const LIBXSLT_TEST_PLUGIN_NS: &str = "http://xmlsoft.org/xslt/testplugin";

/// Handling of a prefix without a namespace binding in `exclude-result-prefixes` or
/// `extension-element-prefixes`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnboundPrefixLists {
    /// XSLT 1.0 section 7.1.1 makes such a prefix an error.
    /// <https://www.w3.org/TR/1999/REC-xslt-19991116#literal-result-element>
    #[default]
    Reject,
    /// Skip only that prefix, as libxslt does after reporting it as a warning.
    Ignore,
}

/// XSLT compiler with an explicit resource boundary and compile budget.
pub struct Compiler<R> {
    resolver: Arc<R>,
    budget: CompileBudget,
    prefix_lists: UnboundPrefixLists,
    base_components: usize,
    unwound: Option<Arc<super::UnwoundUsage<ParseUsage>>>,
}

impl<R: Resolver> Compiler<R> {
    #[must_use]
    pub fn new(resolver: Arc<R>, budget: CompileBudget) -> Self {
        Self {
            resolver,
            budget,
            prefix_lists: UnboundPrefixLists::Reject,
            base_components: 0,
            unwound: None,
        }
    }

    /// Record in `unwound` the parser work a compilation admitted if a panic
    /// from the resolver unwinds it, when no [`Reported`] usage is returned.
    /// A recorder that already holds a record is refused before the
    /// compilation starts.
    #[must_use]
    pub fn with_unwound_usage(mut self, unwound: Arc<super::UnwoundUsage<ParseUsage>>) -> Self {
        self.unwound = Some(unwound);
        self
    }

    /// Select how unbound prefixes in namespace prefix lists are handled.
    #[must_use]
    pub fn unbound_prefix_lists(mut self, handling: UnboundPrefixLists) -> Self {
        self.prefix_lists = handling;
        self
    }

    /// The number of `xml:base` values the base URI given to compile was
    /// itself resolved from, as when a stylesheet embedded in a larger document
    /// inherits that document's `xml:base` declarations. The stylesheet's own
    /// declarations continue that count under [`CompileBudget::xml_base`]'s
    /// component limit (XML Base section 4.2); modules read from their own URI
    /// start from none.
    #[must_use]
    pub fn base_components(mut self, components: usize) -> Self {
        self.base_components = components;
        self
    }

    /// Compile a complete stylesheet graph into immutable executable IR.
    ///
    /// # Errors
    /// Returns XML/static errors, resolver refusals or exhaustion of the compile budget.
    pub fn compile(&self, xml: &str, base_uri: Option<&str>) -> Result<Stylesheet> {
        self.compile_reported(xml, base_uri).outcome
    }

    /// [`Self::compile`], also reporting the parser work it admitted.
    #[must_use]
    pub fn compile_reported(
        &self,
        xml: &str,
        base_uri: Option<&str>,
    ) -> Reported<Stylesheet, ParseUsage> {
        let held = match self.hold_recorder() {
            Ok(held) => held,
            Err(error) => {
                return Reported {
                    outcome: Err(error),
                    usage: ParseUsage::default(),
                };
            }
        };
        self.compile_with_workspace(xml, base_uri, 0, held.as_ref())
    }

    /// The unwound-usage recorder, held from a public entry point to the
    /// compilation's end, a returned error included: a run holding it
    /// refuses a competing one before that one does any work, decoding
    /// included.
    fn hold_recorder(&self) -> Result<Option<super::budget::HeldRecorder<'_, ParseUsage>>> {
        self.unwound
            .as_deref()
            .map(super::UnwoundUsage::hold)
            .transpose()
    }

    fn compile_with_workspace(
        &self,
        xml: &str,
        base_uri: Option<&str>,
        decoded_workspace: usize,
        held: Option<&super::budget::HeldRecorder<'_, ParseUsage>>,
    ) -> Reported<Stylesheet, ParseUsage> {
        if let Err(error) = ensure(
            BudgetKind::StylesheetBytes,
            self.budget.stylesheet_bytes,
            xml.len(),
        ) {
            return Reported {
                outcome: Err(error),
                usage: ParseUsage::default(),
            };
        }
        let mut state = CompileState::new(self.budget, xml.len());
        state.principal_base_components = self.base_components;
        state.prefix_lists = self.prefix_lists;
        let mut compile = || {
            state.charge_owned(decoded_workspace)?;
            self.compile_module(xml, base_uri, None, None, &mut state, 1)?;
            // The principal's semantic parse resolves its xml:base values within
            // the compile's XML Base limits, as each module's parse does.
            let principal_document = if let Some(module) = state
                .module_documents
                .remove(&StylesheetDocumentId::PRINCIPAL)
            {
                module.document
            } else {
                let components = state.principal_base_components;
                parse_semantic_document_metered(xml, (base_uri, components), &mut state)?
            };
            let principal_base_uri = clone_compile_string(base_uri, &mut state)?;
            Ok((principal_document, principal_base_uri))
        };
        let outcome = match held {
            None => compile(),
            // A resolver's panic skips the report below; the parser work the
            // compilation admitted until then is recorded for the caller, and
            // only for a compilation that unwound.
            Some(held) => {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut compile)) {
                    Ok(outcome) => outcome,
                    Err(panic) => {
                        held.record(state.parse_work.usage());
                        std::panic::resume_unwind(panic)
                    }
                }
            }
        };
        let usage = state.parse_work.usage();
        let outcome = outcome.and_then(|(principal_document, principal_base_uri)| {
            let mut stylesheet = state.finish()?;
            stylesheet.principal_document = principal_document;
            stylesheet.principal_base_uri = principal_base_uri;
            Ok(stylesheet)
        });
        Reported { outcome, usage }
    }

    /// Decode and compile a complete stylesheet graph from external XML bytes.
    ///
    /// # Errors
    /// Returns decoding/XML/static failures, resolver refusals or compile-budget exhaustion.
    pub fn compile_bytes(&self, bytes: &[u8], base_uri: Option<&str>) -> Result<Stylesheet> {
        // Held before decoding, which is the compilation's work too.
        let held = self.hold_recorder()?;
        ensure(
            BudgetKind::StylesheetBytes,
            self.budget.stylesheet_bytes,
            bytes.len(),
        )?;
        let decoded_limit = self.budget.stylesheet_bytes.min(self.budget.owned_bytes);
        let xml =
            xml_sec_xml_input::decode_xml_bounded(bytes, None, decoded_limit).map_err(|error| {
                match error {
                    xml_sec_xml_input::Error::DecodedLimit { actual, .. }
                        if self.budget.owned_bytes <= self.budget.stylesheet_bytes =>
                    {
                        Error::Budget {
                            kind: BudgetKind::OwnedBytes,
                            limit: self.budget.owned_bytes,
                            actual,
                        }
                    }
                    xml_sec_xml_input::Error::DecodedLimit { actual, .. } => Error::Budget {
                        kind: BudgetKind::StylesheetBytes,
                        limit: self.budget.stylesheet_bytes,
                        actual,
                    },
                    error => Error::Xml(error.to_string()),
                }
            })?;
        let (xml, decoded_workspace) = classify_decoded_workspace(xml);
        self.compile_with_workspace(&xml, base_uri, decoded_workspace, held.as_ref())
            .outcome
    }

    fn compile_module(
        &self,
        xml: &str,
        base_uri: Option<&str>,
        fragment: Option<&str>,
        inherited_precedence: Option<usize>,
        state: &mut CompileState,
        depth: usize,
    ) -> Result<()> {
        ensure(
            BudgetKind::RecursionDepth,
            state.budget.recursion_depth,
            depth,
        )?;
        with_compiler_document(xml, base_uri, state, |document, state| {
            let root = stylesheet_module_root(document, fragment, state.current_module_document())?;
            self.compile_module_root(root, xml, base_uri, inherited_precedence, state, depth)
        })
    }

    fn compile_module_root(
        &self,
        root: roxmltree::Node<'_, '_>,
        source_xml: &str,
        base_uri: Option<&str>,
        inherited_precedence: Option<usize>,
        state: &mut CompileState,
        depth: usize,
    ) -> Result<()> {
        let StylesheetModuleKind::Standard { forward } = stylesheet_module_kind(root)? else {
            let precedence = inherited_precedence.unwrap_or_else(|| state.next_precedence());
            return self.compile_literal_result_stylesheet(root, precedence, state, depth);
        };
        validate_standard_stylesheet_content(root)?;
        validate_top_level_declaration_attributes(root, forward)?;
        validate_namespace_prefix_attributes(root, forward, self.prefix_lists)?;
        let mut saw_non_import = false;
        self.compile_effective_imports(
            root,
            source_xml,
            base_uri,
            state,
            depth,
            &mut saw_non_import,
        )?;
        let local_precedence = inherited_precedence.unwrap_or_else(|| state.next_precedence());
        self.compile_effective_declarations(
            root,
            source_xml,
            base_uri,
            local_precedence,
            state,
            depth,
        )
    }

    fn compile_included_imports(
        &self,
        root: roxmltree::Node<'_, '_>,
        source_xml: &str,
        base_uri: Option<&str>,
        state: &mut CompileState,
        depth: usize,
        saw_non_import: &mut bool,
    ) -> Result<()> {
        if let StylesheetModuleKind::Standard { forward } = stylesheet_module_kind(root)? {
            validate_standard_stylesheet_content(root)?;
            validate_top_level_declaration_attributes(root, forward)?;
            validate_namespace_prefix_attributes(root, forward, self.prefix_lists)?;
            self.compile_effective_imports(
                root,
                source_xml,
                base_uri,
                state,
                depth,
                saw_non_import,
            )?;
        }
        Ok(())
    }

    fn compile_external_imports(
        &self,
        resource: &Arc<ResolvedResource>,
        fragment: Option<&str>,
        state: &mut CompileState,
        depth: usize,
        saw_non_import: &mut bool,
    ) -> Result<()> {
        Self::enter_resource(resource, fragment, state, |state| {
            let source = resource_source(resource, state)?;
            with_compiler_document(
                source.as_str(),
                Some(&resource.canonical_uri),
                state,
                |document, state| {
                    let root = stylesheet_module_root(
                        document,
                        fragment,
                        state.current_module_document(),
                    )?;
                    self.compile_included_imports(
                        root,
                        source.as_str(),
                        Some(&resource.canonical_uri),
                        state,
                        depth,
                        saw_non_import,
                    )
                },
            )
        })
    }

    fn compile_effective_imports(
        &self,
        root: roxmltree::Node<'_, '_>,
        source_xml: &str,
        base_uri: Option<&str>,
        state: &mut CompileState,
        depth: usize,
        saw_non_import: &mut bool,
    ) -> Result<()> {
        for child in root.children().filter(roxmltree::Node::is_element) {
            let is_import = child.has_tag_name((XSLT_NS, "import"));
            if is_import && *saw_non_import {
                return Err(Error::Static(
                    "xsl:import must precede all other top-level declarations".into(),
                ));
            }
            if is_import {
                ensure(
                    BudgetKind::RecursionDepth,
                    state.budget.recursion_depth,
                    depth + 1,
                )?;
                let module =
                    self.resolve_module(child, base_uri, ResolvePurpose::Import, true, state)?;
                match module {
                    ResolvedModule::Local { fragment } => {
                        let target =
                            Self::local_module_root(child, fragment, source_xml, base_uri, state)?;
                        let document_id = state.current_stylesheet_document();
                        Self::enter_module(
                            document_id,
                            base_uri.unwrap_or(""),
                            Some(fragment),
                            state,
                            |state| {
                                state.charge_local_module_ir(target)?;
                                self.compile_module_root(
                                    target,
                                    source_xml,
                                    base_uri,
                                    None,
                                    state,
                                    depth + 1,
                                )
                            },
                        )?;
                    }
                    ResolvedModule::External { resource, fragment } => {
                        Self::enter_resource(&resource, fragment, state, |state| {
                            let source = resource_source(&resource, state)?;
                            self.compile_module(
                                source.as_str(),
                                Some(&resource.canonical_uri),
                                fragment,
                                None,
                                state,
                                depth + 1,
                            )
                        })?;
                    }
                }
            } else if child.has_tag_name((XSLT_NS, "include")) {
                ensure(
                    BudgetKind::RecursionDepth,
                    state.budget.recursion_depth,
                    depth + 1,
                )?;
                let module =
                    self.resolve_module(child, base_uri, ResolvePurpose::Include, true, state)?;
                match module {
                    ResolvedModule::Local { fragment } => {
                        let target =
                            Self::local_module_root(child, fragment, source_xml, base_uri, state)?;
                        let document_id = state.current_stylesheet_document();
                        Self::enter_module(
                            document_id,
                            base_uri.unwrap_or(""),
                            Some(fragment),
                            state,
                            |state| {
                                self.compile_included_imports(
                                    target,
                                    source_xml,
                                    base_uri,
                                    state,
                                    depth + 1,
                                    saw_non_import,
                                )
                            },
                        )?;
                    }
                    ResolvedModule::External { resource, fragment } => {
                        self.compile_external_imports(
                            &resource,
                            fragment,
                            state,
                            depth + 1,
                            saw_non_import,
                        )?;
                    }
                }
                // XSLT 1.0 section 2.6.2 requires imports to precede every other top-level
                // element, explicitly including xsl:include after its imports are expanded.
                // https://www.w3.org/TR/1999/REC-xslt-19991116#import
                *saw_non_import = true;
            } else {
                *saw_non_import = true;
            }
        }
        Ok(())
    }

    fn compile_effective_declarations(
        &self,
        root: roxmltree::Node<'_, '_>,
        source_xml: &str,
        base_uri: Option<&str>,
        precedence: usize,
        state: &mut CompileState,
        depth: usize,
    ) -> Result<()> {
        let forward = module_forward_compatible(root)?;
        for child in root.children().filter(roxmltree::Node::is_element) {
            if child.has_tag_name((XSLT_NS, "import")) {
                continue;
            }
            if child.has_tag_name((XSLT_NS, "include")) {
                ensure(
                    BudgetKind::RecursionDepth,
                    state.budget.recursion_depth,
                    depth + 1,
                )?;
                let module =
                    self.resolve_module(child, base_uri, ResolvePurpose::Include, false, state)?;
                match module {
                    ResolvedModule::Local { fragment } => {
                        let target =
                            Self::local_module_root(child, fragment, source_xml, base_uri, state)?;
                        let document_id = state.current_stylesheet_document();
                        Self::enter_module(
                            document_id,
                            base_uri.unwrap_or(""),
                            Some(fragment),
                            state,
                            |state| {
                                state.charge_local_module_ir(target)?;
                                match stylesheet_module_kind(target)? {
                                    StylesheetModuleKind::Standard { .. } => self
                                        .compile_effective_declarations(
                                            target,
                                            source_xml,
                                            base_uri,
                                            precedence,
                                            state,
                                            depth + 1,
                                        ),
                                    StylesheetModuleKind::Simplified => self
                                        .compile_literal_result_stylesheet(
                                            target,
                                            precedence,
                                            state,
                                            depth + 1,
                                        ),
                                }
                            },
                        )?;
                    }
                    ResolvedModule::External { resource, fragment } => {
                        Self::enter_resource(&resource, fragment, state, |state| {
                            let source = resource_source(&resource, state)?;
                            with_frontend_document(source.as_str(), state, |document, state| {
                                let module_base = Some(resource.canonical_uri.as_str());
                                with_static_bases(document, module_base, state, |state| {
                                    let included_root = stylesheet_module_root(
                                        document,
                                        fragment,
                                        state.current_module_document(),
                                    )?;
                                    match stylesheet_module_kind(included_root)? {
                                        StylesheetModuleKind::Standard { .. } => self
                                            .compile_effective_declarations(
                                                included_root,
                                                source.as_str(),
                                                module_base,
                                                precedence,
                                                state,
                                                depth + 1,
                                            ),
                                        StylesheetModuleKind::Simplified => self
                                            .compile_literal_result_stylesheet(
                                                included_root,
                                                precedence,
                                                state,
                                                depth + 1,
                                            ),
                                    }
                                })
                            })
                        })?;
                    }
                }
                continue;
            }
            self.compile_top_level(child, precedence, forward, state, depth)?;
        }
        Ok(())
    }

    fn resolve_module<'input>(
        &self,
        node: roxmltree::Node<'input, 'input>,
        base_uri: Option<&str>,
        purpose: ResolvePurpose,
        count_local_module: bool,
        state: &mut CompileState,
    ) -> Result<ResolvedModule<'input>> {
        // XSLT 1.0 sections 2.6.1 and 2.6.2 define include/import as EMPTY. Validate the
        // declaration before URI resolution so malformed syntax cannot cause external access.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#include
        require_empty_instruction(node)?;
        let href = required_attr(node, "href")?;
        let (resource_href, fragment) = href
            .split_once('#')
            .map_or((href, None), |(resource, fragment)| {
                (resource, Some(fragment))
            });
        if fragment == Some("") {
            return Err(Error::Static(
                "stylesheet module fragment identifier must not be empty".into(),
            ));
        }
        // The shared base is borrowed until the request is charged: a copy
        // is owned only by a request the workspace admitted.
        let static_base = state.static_base(node).uri;
        let effective_base = static_base.as_deref();
        if let Some(fragment) = fragment
            && resource_href.is_empty()
            && effective_base == base_uri
        {
            // Includes are visited once for imports and again for declarations;
            // account for them during the first pass, before nested expansion.
            if count_local_module {
                state.imported_modules = state.imported_modules.saturating_add(1);
                ensure(
                    BudgetKind::ImportedModules,
                    state.budget.imported_modules,
                    state.imported_modules,
                )?;
            }
            return Ok(ResolvedModule::Local { fragment });
        }
        let request_owned_bytes = resolve_request_retained_bytes(resource_href, effective_base);
        state.charge_owned(request_owned_bytes)?;
        let request = ResolveRequest {
            href: resource_href.to_owned(),
            base_uri: effective_base.map(str::to_owned),
            purpose,
        };
        if let Some(resource) = state.resolved_requests.get(&request) {
            self.resolver.authorize(super::ResourceAccess::Retained {
                request: super::ResolveRequest::new(resource_href, effective_base, purpose),
                identity: &resource.identity,
            })?;
            let resource = Arc::clone(resource);
            state.release_owned(request_owned_bytes);
            return Ok(ResolvedModule::External { resource, fragment });
        }
        state.imported_modules = state.imported_modules.saturating_add(1);
        ensure(
            BudgetKind::ImportedModules,
            state.budget.imported_modules,
            state.imported_modules,
        )?;
        self.resolver
            .authorize(super::ResourceAccess::Request(super::ResolveRequest::new(
                resource_href,
                effective_base,
                purpose,
            )))?;
        let most_bytes = state.module_offer();
        let resolved = match self.resolver.resolve(
            super::ResolveRequest::new(resource_href, effective_base, purpose)
                .holding_at_most(most_bytes),
        ) {
            Ok(resource) => resource,
            Err(error) => return Err(state.failed_read(error, most_bytes, request_owned_bytes)),
        };
        state.admit_offered(resolved.bytes.len(), most_bytes, request_owned_bytes)?;
        self.resolver.authorize(super::ResourceAccess::Retained {
            request: super::ResolveRequest::new(resource_href, effective_base, purpose),
            identity: &resolved.identity,
        })?;
        let (resource, document_id, new_identity) =
            if let Some(previous) = state.resolved_identities.get(&resolved.identity) {
                if previous.resource.as_ref() != &resolved {
                    state.release_owned(request_owned_bytes);
                    return Err(Error::StaleResource {
                        identity: resolved.identity,
                    });
                }
                (Arc::clone(&previous.resource), previous.document_id, false)
            } else {
                state.check_stylesheet(resolved.bytes.len())?;
                state.charge_owned(new_resolved_identity_retained_bytes(&resolved))?;
                let document_id = StylesheetDocumentId(state.module_documents.len() + 1);
                (Arc::new(resolved), document_id, true)
            };
        if new_identity {
            state.cache_module_document(&resource, document_id, self.resolver.as_ref())?;
        }
        state
            .resolved_requests
            .insert(request, Arc::clone(&resource));
        Ok(ResolvedModule::External { resource, fragment })
    }

    fn enter_resource<T>(
        resource: &Arc<ResolvedResource>,
        fragment: Option<&str>,
        state: &mut CompileState,
        compile: impl FnOnce(&mut CompileState) -> Result<T>,
    ) -> Result<T> {
        let document_id = state.resolved_identities[&resource.identity].document_id;
        Self::enter_module(
            document_id,
            &resource.canonical_uri,
            fragment,
            state,
            compile,
        )
    }

    #[expect(
        clippy::expect_used,
        reason = "the active module was pushed before its compilation ran, and only this pops it"
    )]
    fn enter_module<T>(
        document_id: StylesheetDocumentId,
        uri: &str,
        fragment: Option<&str>,
        state: &mut CompileState,
        compile: impl FnOnce(&mut CompileState) -> Result<T>,
    ) -> Result<T> {
        if state.active_resources.iter().any(|active| {
            active.document_id == document_id && active.fragment.as_deref() == fragment
        }) {
            return Err(Error::Static(format!(
                "stylesheet include/import cycle at {}{}",
                uri,
                fragment.map_or(String::new(), |fragment| format!("#{fragment}"))
            )));
        }
        // XSLT 1.0 section 2.7 makes the fragment part of an embedded stylesheet module's
        // identity. Distinct modules in one XML resource must not alias in the active set.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#embedded
        let fragment_bytes = fragment.map_or(0, str::len);
        state.charge_owned(fragment_bytes)?;
        if let Err(error) = state.push_active_resource(ActiveResource {
            document_id,
            fragment: fragment.map(Into::into),
        }) {
            state.release_owned(fragment_bytes);
            return Err(error);
        }
        let result = compile(state);
        let active = state
            .active_resources
            .pop()
            .expect("the active stylesheet module was pushed before compilation");
        let fragment_bytes = active.fragment.as_ref().map_or(0, |value| value.len());
        drop(active);
        state.release_owned(fragment_bytes);
        result
    }

    fn local_module_root<'nodes, 'input>(
        include_or_import: roxmltree::Node<'nodes, 'input>,
        fragment: &str,
        source_xml: &str,
        base_uri: Option<&str>,
        state: &mut CompileState,
    ) -> Result<roxmltree::Node<'nodes, 'input>> {
        let document_id = state.current_stylesheet_document();
        if !state.module_documents.contains_key(&document_id) {
            let components = state.document_base_components();
            let document =
                parse_semantic_document_metered(source_xml, (base_uri, components), state)?;
            state.charge_owned(module_document_cache_entry_bytes())?;
            state.module_documents.insert(
                document_id,
                ModuleDocument {
                    id: document_id,
                    document,
                },
            );
        }
        let target = stylesheet_module_root(
            include_or_import.document(),
            Some(fragment),
            state.current_module_document(),
        )?;
        if include_or_import
            .ancestors()
            .any(|ancestor| ancestor == target)
        {
            return Err(Error::Static(format!(
                "stylesheet include/import cycle at #{fragment}"
            )));
        }
        Ok(target)
    }

    fn compile_literal_result_stylesheet(
        &self,
        root: roxmltree::Node<'_, '_>,
        precedence: usize,
        state: &mut CompileState,
        depth: usize,
    ) -> Result<()> {
        let version = root.attribute((XSLT_NS, "version")).ok_or_else(|| {
            Error::Static("literal result stylesheet requires xsl:version".into())
        })?;
        let forward = stylesheet_version_is_forward_compatible(version)?;
        let order = state.next_order();
        // "/" calls no document(), so it needs no base.
        let pattern = Pattern::new(
            "/",
            root,
            (None, state.current_stylesheet_document()),
            state.workspace(),
        )?;
        let context = CompileContext::new(
            forward,
            depth,
            state.budget.recursion_depth,
            state.static_bases(),
            state.current_stylesheet_document(),
            state.workspace(),
            self.prefix_lists,
        )?;
        let body = vec![compile_literal_element(root, context)?].into();
        state.templates.push(Template {
            name: None,
            pattern: Some(pattern),
            mode: None,
            priority: 0.5,
            precedence,
            order,
            params: Arc::from([]),
            body,
        });
        Ok(())
    }

    fn compile_exslt_function(
        &self,
        node: roxmltree::Node<'_, '_>,
        precedence: usize,
        forward: bool,
        state: &mut CompileState,
        depth: usize,
    ) -> Result<()> {
        validate_exslt_function_result_structure(node)?;
        let context = CompileContext::new(
            forward,
            depth,
            state.budget.recursion_depth,
            state.static_bases(),
            state.current_stylesheet_document(),
            state.workspace(),
            self.prefix_lists,
        )?
        .inside_function();
        let (params, body) = compile_parameterized_sequence(node, &context)?;
        drop(context);
        let order = state.next_order();
        let name = required_qname_attr(node, "name")?;
        // EXSLT func:function requires a non-null namespace so it cannot replace a core binding.
        // https://exslt.github.io/func/elements/function/index.html
        if name.namespace.is_none() {
            return Err(Error::Static(
                "EXSLT func:function name requires a namespace prefix".into(),
            ));
        }
        state.functions.push(ExsltFunction {
            name,
            params,
            body,
            precedence,
            order,
        });
        Ok(())
    }

    fn compile_template(
        &self,
        node: roxmltree::Node<'_, '_>,
        precedence: usize,
        forward: bool,
        state: &mut CompileState,
        depth: usize,
    ) -> Result<()> {
        let name = optional_qname_attr(node, "name")?;
        let patterns = node
            .attribute("match")
            .map(|value| {
                Pattern::template_branches(
                    value,
                    node,
                    &(
                        state.static_base(node).uri,
                        state.current_stylesheet_document(),
                    ),
                    state.workspace(),
                )
            })
            .transpose()?
            .unwrap_or_default();
        if name.is_none() && patterns.is_empty() {
            return Err(Error::Static("xsl:template requires name or match".into()));
        }
        let explicit_priority = node
            .attribute("priority")
            .map(|value| {
                let priority = super::xpath::xpath_number(value);
                priority.is_finite().then_some(priority).ok_or_else(|| {
                    Error::Static("template priority must be a finite XPath number".into())
                })
            })
            .transpose()?
            .filter(|_| !patterns.is_empty());
        // XSLT 1.0 sections 5.5 and 6 make priority irrelevant to named-template invocation.
        // Validate its lexical value first, then discard it for a named-only template.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#named-templates
        let mode = optional_qname_attr(node, "mode")?;
        // XSLT 1.0 section 5.7 forbids mode when the template has no match rule.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#modes
        if patterns.is_empty() && mode.is_some() {
            return Err(Error::Static(
                "xsl:template mode requires a match attribute".into(),
            ));
        }
        let context = CompileContext::new(
            forward,
            depth,
            state.budget.recursion_depth,
            state.static_bases(),
            state.current_stylesheet_document(),
            state.workspace(),
            self.prefix_lists,
        )?;
        let (params, body) = compile_parameterized_sequence(node, &context)?;
        drop(context);
        let params: Arc<[Variable]> = params.into();
        let order = state.next_order();
        if patterns.is_empty() {
            state.templates.push(Template {
                name,
                pattern: None,
                mode,
                priority: 0.0,
                precedence,
                order,
                params,
                body,
            });
        } else {
            let pattern_buffer_bytes = patterns.capacity() * std::mem::size_of::<Pattern>();
            for (index, pattern) in patterns.into_iter().enumerate() {
                state.templates.push(Template {
                    name: (index == 0).then(|| name.clone()).flatten(),
                    priority: match explicit_priority {
                        Some(priority) => priority,
                        None => pattern.default_priority(state.workspace())?,
                    },
                    pattern: Some(pattern),
                    mode: mode.clone(),
                    precedence,
                    order,
                    params: Arc::clone(&params),
                    body: Arc::clone(&body),
                });
            }
            state.workspace().release(pattern_buffer_bytes);
        }
        Ok(())
    }

    fn compile_top_level(
        &self,
        node: roxmltree::Node<'_, '_>,
        precedence: usize,
        forward: bool,
        state: &mut CompileState,
        depth: usize,
    ) -> Result<()> {
        if is_exslt_function_declaration(node, self.prefix_lists)? {
            return self.compile_exslt_function(node, precedence, forward, state, depth);
        }
        if node.tag_name().namespace() != Some(XSLT_NS) {
            if node.tag_name().namespace().is_some() || forward {
                return Ok(());
            }
            // XSLT 1.0 section 2.2 permits extension top-level elements only when their
            // expanded name has a non-null namespace URI. Section 2.5 separately requires
            // unknown top-level elements to be ignored during forwards-compatible processing.
            // https://www.w3.org/TR/1999/REC-xslt-19991116#stylesheet-element
            return Err(Error::Static(
                "non-XSLT top-level elements require a namespace".into(),
            ));
        }
        match node.tag_name().name() {
            "template" => {
                self.compile_template(node, precedence, forward, state, depth)?;
            }
            "variable" | "param" => {
                let variable = compile_variable(
                    node,
                    &CompileContext::new(
                        forward,
                        depth,
                        state.budget.recursion_depth,
                        state.static_bases(),
                        state.current_stylesheet_document(),
                        state.workspace(),
                        self.prefix_lists,
                    )?,
                )?;
                let order = state.next_order();
                state.globals.push(GlobalVariable {
                    variable,
                    precedence,
                    order,
                    is_parameter: node.tag_name().name() == "param",
                });
            }
            "output" => merge_output(
                &mut state.output,
                &mut state.output_precedence,
                node,
                precedence,
                forward,
            )?,
            "strip-space" | "preserve-space" => {
                state.add_whitespace_declaration(node, precedence)?;
            }
            "key" => state.add_key_declaration(node)?,
            "decimal-format" => {
                // XSLT 1.0 section 12.3 defines xsl:decimal-format as EMPTY.
                // https://www.w3.org/TR/1999/REC-xslt-19991116#format-number
                require_empty_instruction(node)?;
                let format = DecimalFormat::parse(node)?;
                if let Some(existing) = state
                    .decimal_formats
                    .iter()
                    .find(|existing| existing.name == format.name)
                {
                    // XSLT 1.0 section 12.3 permits a repeated named/default declaration only
                    // when every effective attribute value is identical, even across import
                    // precedence. https://www.w3.org/TR/1999/REC-xslt-19991116#format-number
                    if existing != &format {
                        return Err(existing.conflict());
                    }
                } else {
                    state.decimal_formats.push(format);
                }
            }
            "namespace-alias" => {
                // XSLT 1.0 section 7.1.1 and its element syntax define this declaration as
                // EMPTY. Validate before parsing and merging its namespace mapping.
                // https://www.w3.org/TR/1999/REC-xslt-19991116#namespace-alias
                require_empty_instruction(node)?;
                merge_namespace_alias(
                    &mut state.namespace_aliases,
                    &mut state.namespace_alias_index,
                    parse_namespace_alias(node, precedence)?,
                );
            }
            "attribute-set" => {
                let order = state.next_order();
                let context = CompileContext::new(
                    forward,
                    depth,
                    state.budget.recursion_depth,
                    state.static_bases(),
                    state.current_stylesheet_document(),
                    state.workspace(),
                    self.prefix_lists,
                )?;
                let attribute_set = AttributeSet::parse(node, &context, precedence, order)?;
                drop(context);
                state.attribute_sets.push(attribute_set);
            }
            _unknown if forward => {}
            unknown => return Err(Error::Static(format!("unknown top-level xsl:{unknown}"))),
        }
        Ok(())
    }
}

fn clone_compile_string(value: Option<&str>, state: &mut CompileState) -> Result<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };
    state.charge_owned(value.len())?;
    let mut owned = String::new();
    if owned.try_reserve_exact(value.len()).is_err() {
        state.release_owned(value.len());
        return Err(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            limit: state.budget.owned_bytes,
            actual: usize::MAX,
        });
    }
    let capacity = owned.capacity();
    if capacity > value.len() {
        if let Err(error) = state.charge_owned(capacity - value.len()) {
            state.release_owned(value.len());
            return Err(error);
        }
    } else {
        state.release_owned(value.len() - capacity);
    }
    owned.push_str(value);
    Ok(Some(owned))
}

fn classify_decoded_workspace(xml: Cow<'_, str>) -> (Cow<'_, str>, usize) {
    let workspace = match &xml {
        Cow::Owned(xml) => xml.capacity(),
        Cow::Borrowed(_) => 0,
    };
    (xml, workspace)
}

fn validate_standard_stylesheet_content(root: roxmltree::Node<'_, '_>) -> Result<()> {
    // XSLT 1.0 section 2.2 permits only template top-level declarations after stylesheet
    // whitespace stripping; other character data is a static error.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#stylesheet-element
    if root
        .children()
        .any(|child| child.is_text() && !is_ignorable_stylesheet_text(child))
    {
        return Err(Error::Static(
            "non-whitespace character data is not allowed at stylesheet top level".into(),
        ));
    }
    Ok(())
}

/// Immutable compiled XSLT stylesheet.
#[derive(Debug, Clone)]
pub struct Stylesheet {
    pub(crate) principal_document: Document,
    pub(crate) principal_base_uri: Option<String>,
    pub(crate) module_documents: Arc<[ModuleDocument]>,
    pub(crate) templates: Arc<[Template]>,
    pub(crate) named_template_index: Arc<HashMap<ExpandedName, usize>>,
    pub(crate) globals: Arc<[GlobalVariable]>,
    /// The names [`Self::globals`] bind.
    pub(crate) global_names: Arc<HashSet<ExpandedName>>,
    pub(crate) output: OutputDefinition,
    pub(crate) whitespace: Arc<[(NameTest, bool, usize, usize)]>,
    pub(crate) keys: Arc<[KeyDeclaration]>,
    pub(crate) key_name_indices: Arc<[usize]>,
    pub(crate) decimal_formats: Arc<[DecimalFormat]>,
    pub(crate) namespace_aliases: Arc<[NamespaceAlias]>,
    pub(crate) namespace_alias_index: Arc<HashMap<Arc<str>, usize>>,
    pub(crate) default_namespace_alias: Option<usize>,
    pub(crate) attribute_sets: Arc<[AttributeSet]>,
    pub(crate) functions: Arc<[ExsltFunction]>,
    pub(crate) function_names: Arc<HashSet<ExpandedName>>,
    pub(crate) resource_identities: Arc<[ResourceIdentity]>,
    pub(crate) retained_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct StylesheetDocumentId(pub(crate) usize);

impl StylesheetDocumentId {
    pub(crate) const PRINCIPAL: Self = Self(0);
}

#[derive(Debug, Clone)]
pub(crate) struct ModuleDocument {
    pub(crate) id: StylesheetDocumentId,
    pub(crate) document: Document,
}

impl Stylesheet {
    #[must_use]
    pub fn output_definition(&self) -> &OutputDefinition {
        &self.output
    }
    #[must_use]
    pub fn resource_identities(&self) -> &[ResourceIdentity] {
        &self.resource_identities
    }
    /// Bytes this compiled stylesheet retains, as its compilation charged them.
    #[must_use]
    pub const fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Template {
    pub name: Option<ExpandedName>,
    pub pattern: Option<Pattern>,
    pub mode: Option<ExpandedName>,
    pub priority: f64,
    pub precedence: usize,
    pub order: usize,
    pub params: Arc<[Variable]>,
    pub body: InstructionSequence,
}
#[derive(Debug, Clone)]
pub(crate) struct GlobalVariable {
    pub variable: Variable,
    pub precedence: usize,
    pub order: usize,
    pub is_parameter: bool,
}
#[derive(Debug, Clone)]
pub(crate) struct ExsltFunction {
    pub name: ExpandedName,
    pub params: Vec<Variable>,
    pub body: InstructionSequence,
    pub precedence: usize,
    pub order: usize,
}
#[derive(Debug, Clone)]
pub(crate) struct Variable {
    pub name: ExpandedName,
    pub select: Option<Expression>,
    pub content: InstructionSequence,
    pub base_uri: StaticBase,
}

/// The static base URI of a creating instruction (XSLT 1.0 section 3.2) and
/// the number of `xml:base` values it was resolved from, which an `xml:base`
/// refining it in the result continues.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct StaticBase {
    /// Shared by every instruction under the same declaration, and charged once.
    pub uri: Option<Arc<str>>,
    pub components: usize,
}

impl StaticBase {
    pub(crate) fn as_deref(&self) -> Option<&str> {
        self.uri.as_deref()
    }
}
/// The in-scope namespace bindings of an expression, indexed by prefix once
/// so that evaluating it resolves each prefix by binary search rather than
/// by rebuilding a hash table per evaluation. A stylesheet chooses how many
/// bindings there are, so a lookup must not scan them all.
#[derive(Debug, Clone, Default)]
pub(crate) struct NamespaceBindings {
    pairs: Vec<(String, String)>,
    /// Indexes into `pairs` ordered by prefix; equal prefixes keep their
    /// declaration order, so the last of them is the binding in force.
    by_prefix: Box<[usize]>,
}

impl NamespaceBindings {
    pub(crate) fn new(pairs: Vec<(String, String)>) -> Self {
        let mut by_prefix: Box<[usize]> = (0..pairs.len()).collect();
        by_prefix.sort_by(|&left, &right| pairs[left].0.cmp(&pairs[right].0));
        Self { pairs, by_prefix }
    }

    /// The URI bound to `prefix`; a later binding replaces an earlier one.
    pub(crate) fn lookup(&self, prefix: &str) -> Option<&str> {
        let end = self
            .by_prefix
            .partition_point(|&index| self.pairs[index].0.as_str() <= prefix);
        let index = *self.by_prefix.get(end.checked_sub(1)?)?;
        let (bound, uri) = &self.pairs[index];
        (bound == prefix).then_some(uri.as_str())
    }
}

impl std::ops::Deref for NamespaceBindings {
    type Target = [(String, String)];

    fn deref(&self) -> &Self::Target {
        &self.pairs
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Expression {
    pub source: String,
    pub namespaces: Arc<NamespaceBindings>,
    /// Expanded references let execution initialize only globals on the reached `XPath` path.
    pub variable_references: Arc<[ExpandedName]>,
    /// Static base of the stylesheet module that owns this expression.
    pub static_base_uri: Option<Arc<str>>,
    /// Stable identity of the stylesheet document containing this expression.
    pub(crate) stylesheet_document: StylesheetDocumentId,
    /// Engine form prepared under the compile budget. Text created during execution is
    /// prepared per evaluation instead, after its workspace is admitted.
    pub(crate) prepared: Option<PreparedXPath>,
    /// Whether `document()` is in the expression's function library: an
    /// `xpointer()` fragment pointer is evaluated without it.
    pub(crate) reads_documents: bool,
    /// Whether the last namespace binding is the one the engine generated
    /// for the expression's deferred extension calls, rather than one the
    /// stylesheet declared.
    pub(crate) generated_extension_binding: bool,
}
#[derive(Debug, Clone)]
pub(crate) struct Pattern {
    pub source: String,
    pub namespaces: Vec<(String, String)>,
    pub matches_attributes: bool,
    /// Static base of the element declaring the pattern, which a
    /// `document()` in its predicates resolves against (XSLT 1.0 section
    /// 12.1).
    pub static_base_uri: Option<Arc<str>>,
    /// The stylesheet document declaring the pattern.
    pub(crate) stylesheet_document: StylesheetDocumentId,
}
#[derive(Debug, Clone)]
pub(crate) struct Sort {
    pub select: Expression,
    pub data_type: AttributeValueTemplate,
    pub order: AttributeValueTemplate,
    pub case_order: Option<AttributeValueTemplate>,
    pub lang: Option<AttributeValueTemplate>,
    pub forward_compatible: bool,
}
#[derive(Debug, Clone)]
pub(crate) struct WithParam {
    pub variable: Variable,
}
pub(crate) type InstructionSequence = Arc<[Instruction]>;

#[derive(Debug, Clone)]
pub(crate) enum Instruction {
    Text(String, bool),
    LiteralElement {
        // XSLT 1.0 section 3.2 assigns a constructed node the base URI of its creating
        // stylesheet instruction: https://www.w3.org/TR/1999/REC-xslt-19991116#base-uri
        base_uri: StaticBase,
        /// The base before the element's own `xml:base`, which an attribute
        /// set writing `xml:base` refines; kept only when the element both
        /// declares `xml:base` and uses attribute sets.
        outer_base: Option<StaticBase>,
        name: ExpandedName,
        prefix: Option<String>,
        attributes: Vec<LiteralAttribute>,
        namespaces: Vec<Namespace>,
        children: InstructionSequence,
        attribute_sets: Vec<ExpandedName>,
    },
    ApplyTemplates {
        select: Expression,
        mode: Option<ExpandedName>,
        sorts: Vec<Sort>,
        parameters: Vec<WithParam>,
    },
    ApplyImports,
    CallTemplate {
        name: ExpandedName,
        parameters: Vec<WithParam>,
    },
    ForEach {
        select: Expression,
        sorts: Vec<Sort>,
        body: InstructionSequence,
    },
    If {
        test: Expression,
        body: InstructionSequence,
    },
    Choose {
        branches: Vec<(Expression, InstructionSequence)>,
        otherwise: InstructionSequence,
    },
    ValueOf {
        select: Expression,
        disable_output_escaping: bool,
    },
    CopyOf {
        select: Expression,
        base_uri: StaticBase,
    },
    Copy {
        base_uri: StaticBase,
        body: InstructionSequence,
        attribute_sets: Vec<ExpandedName>,
    },
    Element {
        // Computed and literal result elements share the same creating-instruction rule.
        base_uri: StaticBase,
        name: AttributeValueTemplate,
        namespace: Option<AttributeValueTemplate>,
        namespaces: Vec<(String, String)>,
        body: InstructionSequence,
        attribute_sets: Vec<ExpandedName>,
    },
    Attribute {
        name: AttributeValueTemplate,
        namespace: Option<AttributeValueTemplate>,
        namespaces: Vec<(String, String)>,
        body: InstructionSequence,
    },
    Comment(InstructionSequence),
    Processing {
        name: AttributeValueTemplate,
        body: InstructionSequence,
    },
    Number(NumberInstruction),
    Variable(Variable),
    Message {
        terminate: bool,
        body: InstructionSequence,
    },
    SecondaryOutput {
        uri: AttributeValueTemplate,
        properties: Vec<(String, AttributeValueTemplate)>,
        body: InstructionSequence,
    },
    ExtensionFallback {
        name: String,
        present: bool,
        body: InstructionSequence,
    },
    CompatibilityComment(String),
    FunctionResult {
        select: Option<Expression>,
        content: InstructionSequence,
        base_uri: StaticBase,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct LiteralAttribute {
    pub name: ExpandedName,
    pub prefix: Option<String>,
    pub value: AttributeValueTemplate,
}
#[derive(Debug, Clone)]
pub(crate) struct AttributeValueTemplate(pub Vec<AvtPart>);

impl AttributeValueTemplate {
    /// Whether the template's value is its text: no expression, and no
    /// doubled brace, which would leave one brace in the literal.
    pub(crate) fn is_its_text(&self) -> bool {
        self.0.iter().all(|part| match part {
            AvtPart::Literal(text) => !text.contains(['{', '}']),
            AvtPart::Expression(_) => false,
        })
    }
}
#[derive(Debug, Clone)]
pub(crate) enum AvtPart {
    Literal(String),
    Expression(Expression),
}
#[derive(Debug, Clone)]
pub(crate) struct NumberInstruction {
    pub value: Option<Expression>,
    pub count: Option<Pattern>,
    pub from: Option<Pattern>,
    pub level: String,
    pub format: AttributeValueTemplate,
    pub lang: Option<AttributeValueTemplate>,
    pub letter_value: Option<AttributeValueTemplate>,
    pub grouping_separator: Option<AttributeValueTemplate>,
    pub grouping_size: Option<AttributeValueTemplate>,
    pub forward_compatible: bool,
}
#[derive(Debug, Clone)]
pub(crate) struct KeyDeclaration {
    pub name: ExpandedName,
    pub match_pattern: Pattern,
    pub use_expression: Expression,
}
#[derive(Debug, Clone)]
pub(crate) struct NamespaceAlias {
    pub stylesheet_namespace: Option<Arc<str>>,
    pub output_prefix: Option<String>,
    pub result_namespace: Option<String>,
    precedence: usize,
}
#[derive(Debug, Clone)]
pub(crate) struct AttributeSet {
    pub name: ExpandedName,
    pub uses: Vec<ExpandedName>,
    pub attributes: InstructionSequence,
    pub precedence: usize,
    pub order: usize,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecimalFormat {
    pub name: Option<ExpandedName>,
    pub decimal_separator: char,
    pub grouping_separator: char,
    pub infinity: String,
    pub minus_sign: char,
    pub nan: String,
    pub percent: char,
    pub per_mille: char,
    pub zero_digit: char,
    pub digit: char,
    pub pattern_separator: char,
}
#[derive(Debug, Clone)]
pub(crate) struct NameTest {
    pub namespace: NamespaceTest,
    pub local: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NamespaceTest {
    Any,
    None,
    Exact(String),
}

impl Expression {
    /// An expression on `node`, whose static base URI is `static_base_uri`.
    fn new(
        source: &str,
        node: roxmltree::Node<'_, '_>,
        static_base_uri: Option<Arc<str>>,
        stylesheet_document: StylesheetDocumentId,
        max_depth: usize,
        workspace: CompileWorkspace<'_>,
    ) -> Result<Self> {
        workspace.retain(namespace_copy_bytes(node, true, workspace)?)?;
        Self::new_with_namespaces_and_base(
            source,
            Arc::new(NamespaceBindings::new(namespaces(node))),
            static_base_uri,
            stylesheet_document,
            max_depth,
            workspace,
            workspace.pending_source(source, node),
        )
    }

    fn new_with_namespaces_and_base(
        source: &str,
        namespaces: Arc<NamespaceBindings>,
        static_base_uri: Option<Arc<str>>,
        stylesheet_document: StylesheetDocumentId,
        max_depth: usize,
        workspace: CompileWorkspace<'_>,
        validation_workspace: CompileWorkspace<'_>,
    ) -> Result<Self> {
        validate_xpath_prefixes(source, &namespaces, validation_workspace)?;
        {
            let (normalized, workspace) = validation_workspace.normalize(source)?;
            // This AST is only syntax-checked, never evaluated. Logical-document root rewriting
            // belongs to execution; adding those synthetic steps here wastes memory and depth.
            let parsed = workspace.parse_xpath(&normalized, source, false)?;
            ensure(BudgetKind::RecursionDepth, max_depth, parsed.ast_depth())?;
        }
        if validation_workspace.occupied == workspace.occupied {
            workspace.retain(source.len())?;
        }
        let variable_references = referenced_variables_bounded(source, &namespaces, workspace)?;
        // Stylesheet text sizes the preparation buffers, so they are admitted before they
        // exist. They are gone once the form is built; only the form stays retained.
        workspace.reserve(xpath_preparation_bytes(source, &namespaces))?;
        let slot = workspace.xpath_slots.get();
        workspace.xpath_slots.set(slot + 1);
        let prepared = PreparedXPath::new(source, &namespaces, slot);
        workspace.retain(prepared.retained_bytes())?;
        Ok(Self {
            source: source.to_owned(),
            namespaces,
            static_base_uri,
            stylesheet_document,
            variable_references,
            prepared: Some(prepared),
            reads_documents: true,
            generated_extension_binding: false,
        })
    }

    /// An expression over `source` in this one's context, its function
    /// library and namespace bindings included.
    pub(crate) fn derived(&self, source: impl Into<String>) -> Self {
        Self {
            reads_documents: self.reads_documents,
            generated_extension_binding: self.generated_extension_binding,
            ..Self::from_parts(
                source.into(),
                self.namespaces.clone(),
                self.static_base_uri.clone(),
                self.stylesheet_document,
            )
        }
    }

    pub(crate) fn generated(source: impl Into<String>, namespaces: Vec<(String, String)>) -> Self {
        Self::from_parts(
            source.into(),
            Arc::new(NamespaceBindings::new(namespaces)),
            None,
            StylesheetDocumentId::PRINCIPAL,
        )
    }

    /// The expression of an `xpointer()` fragment pointer. Its function
    /// library is `XPath`'s (`XPointer` `xpointer()` scheme, section 5.4), so it has
    /// no `document()`: a pointer selects within the document it was read from.
    /// <https://www.w3.org/TR/xptr-xpointer/#xpointer-functions>
    pub(crate) fn fragment_pointer(source: impl Into<String>) -> Self {
        Self {
            reads_documents: false,
            ..Self::generated(source, Vec::new())
        }
    }

    fn from_parts(
        source: String,
        namespaces: Arc<NamespaceBindings>,
        static_base_uri: Option<Arc<str>>,
        stylesheet_document: StylesheetDocumentId,
    ) -> Self {
        let variable_references = referenced_variables(&source, &namespaces).into();
        Self {
            source,
            namespaces,
            variable_references,
            static_base_uri,
            stylesheet_document,
            prepared: None,
            reads_documents: true,
            generated_extension_binding: false,
        }
    }
}

fn referenced_variables(source: &str, namespaces: &[(String, String)]) -> Vec<ExpandedName> {
    let mut count = 0usize;
    visit_referenced_variables(source, namespaces, |_, _| count += 1);
    let mut output = Vec::with_capacity(count);
    visit_referenced_variables(source, namespaces, |namespace, local| {
        output.push(ExpandedName::new(namespace, local));
    });
    output.sort_unstable_by(|left, right| {
        left.namespace
            .cmp(&right.namespace)
            .then_with(|| left.local.cmp(&right.local))
    });
    output.dedup();
    output
}

fn visit_referenced_variables<'a>(
    source: &'a str,
    namespaces: &'a [(String, String)],
    mut visit: impl FnMut(Option<&'a str>, &'a str),
) {
    let mut quote = None;
    let mut characters = source.char_indices().peekable();
    while let Some((_, character)) = characters.next() {
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
            continue;
        }
        if character != '$' {
            continue;
        }
        let Some(&(byte_start, _)) = characters.peek() else {
            break;
        };
        let mut byte_end = byte_start;
        while let Some(&(offset, character)) = characters.peek() {
            if !super::lexical::is_ncname_char(character) && character != ':' {
                break;
            }
            byte_end = offset + character.len_utf8();
            characters.next();
        }
        let lexical = &source[byte_start..byte_end];
        if is_lexical_qname(lexical) {
            let (prefix, local) = lexical
                .split_once(':')
                .map_or((None, lexical), |(prefix, local)| (Some(prefix), local));
            let namespace = prefix.and_then(|prefix| {
                namespaces
                    .iter()
                    .find(|(candidate, _)| candidate == prefix)
                    .map(|(_, namespace)| namespace.as_str())
            });
            visit(namespace, local);
        }
    }
}

fn referenced_variables_bounded(
    source: &str,
    namespaces: &[(String, String)],
    workspace: CompileWorkspace<'_>,
) -> Result<Arc<[ExpandedName]>> {
    let mut count = 0usize;
    let mut payload = Some(0usize);
    visit_referenced_variables(source, namespaces, |namespace, local| {
        count += 1; // Each reference consumes at least one distinct source byte.
        payload = payload
            .and_then(|bytes| bytes.checked_add(local.len()))
            .and_then(|bytes| bytes.checked_add(namespace.map_or(0, str::len)));
    });
    let vector_bytes = count
        .checked_mul(std::mem::size_of::<ExpandedName>())
        .filter(|bytes| isize::try_from(*bytes).is_ok())
        .ok_or_else(|| workspace.overflow())?;
    let payload = payload.ok_or_else(|| workspace.overflow())?;
    let bytes = vector_bytes
        .checked_add(payload)
        .ok_or_else(|| workspace.overflow())?;
    workspace.retain(bytes)?;
    let references = referenced_variables(source, namespaces);
    let retained_payload = references.iter().fold(0usize, |bytes, name| {
        bytes + name.local.capacity() + name.namespace.as_ref().map_or(0, String::capacity)
    });
    workspace.release(payload - retained_payload);
    let arc_bytes = references
        .len()
        .checked_mul(std::mem::size_of::<ExpandedName>())
        .and_then(|bytes| bytes.checked_add(2 * std::mem::size_of::<usize>()))
        .filter(|bytes| isize::try_from(*bytes).is_ok())
        .ok_or_else(|| workspace.overflow())?;
    // Vec's buffer and the new Arc allocation overlap during conversion; strings move intact.
    workspace.retain(arc_bytes)?;
    let references = references.into();
    workspace.release(vector_bytes);
    Ok(references)
}

fn is_lexical_qname(value: &str) -> bool {
    let mut parts = value.split(':');
    let Some(first) = parts.next() else {
        return false;
    };
    is_ncname(first) && parts.next().is_none_or(is_ncname) && parts.next().is_none()
}
impl Pattern {
    /// The expression of one of this pattern's branches, in the pattern's
    /// context: its namespaces, static base and stylesheet document.
    pub(crate) fn branch_expression(&self, source: String) -> Expression {
        Expression::from_parts(
            source,
            Arc::new(NamespaceBindings::new(self.namespaces.clone())),
            self.static_base_uri.clone(),
            self.stylesheet_document,
        )
    }

    fn new(
        source: &str,
        node: roxmltree::Node<'_, '_>,
        (static_base_uri, stylesheet_document): (Option<Arc<str>>, StylesheetDocumentId),
        workspace: CompileWorkspace<'_>,
    ) -> Result<Self> {
        let validation_workspace = workspace.pending_source(source, node);
        if trim_xml_whitespace(source).is_empty() {
            return Err(validation_workspace.static_error(format_args!("empty template pattern")));
        }
        if contains_variable_reference(source) {
            return Err(validation_workspace.static_error(format_args!(
                "XSLT 1.0 match pattern `{source}` must not contain a variable reference"
            )));
        }
        workspace.retain(namespace_copy_bytes(node, false, workspace)?)?;
        let namespaces = namespaces(node);
        for branch in split_pattern_branches(source) {
            let branch = trim_xml_whitespace(branch);
            let (normalized, branch_workspace) = validation_workspace.normalize(branch)?;
            validate_xslt_pattern_branch(&normalized, branch_workspace)?;
            validate_xpath_prefixes(branch, &namespaces, branch_workspace)?;
            branch_workspace.parse_xpath(&normalized, branch, true)?;
        }
        let matches_attributes = {
            let (normalized, workspace) = validation_workspace.normalize(source)?;
            sxd_xpath_no_unsafe::expression_uses_attribute_axis_bounded(
                &normalized,
                workspace.remaining(),
            )
            .map_err(|error| workspace.parser_error(&error, source, true))?
        };
        if validation_workspace.occupied == workspace.occupied {
            workspace.retain(source.len())?;
        }
        Ok(Self {
            source: source.to_owned(),
            namespaces,
            matches_attributes,
            static_base_uri,
            stylesheet_document,
        })
    }

    fn template_branches(
        source: &str,
        node: roxmltree::Node<'_, '_>,
        context: &(Option<Arc<str>>, StylesheetDocumentId),
        workspace: CompileWorkspace<'_>,
    ) -> Result<Vec<Self>> {
        let count = split_pattern_branches(source).count();
        let bytes = count
            .checked_mul(std::mem::size_of::<Self>())
            .filter(|bytes| isize::try_from(*bytes).is_ok())
            .ok_or_else(|| workspace.overflow())?;
        workspace.retain(bytes)?;
        let mut patterns = Vec::with_capacity(count);
        for branch in split_pattern_branches(source) {
            patterns.push(Self::new(
                trim_xml_whitespace(branch),
                node,
                context.clone(),
                workspace,
            )?);
        }
        Ok(patterns)
    }
    fn default_priority(&self, workspace: CompileWorkspace<'_>) -> Result<f64> {
        let (normalized, _) = workspace.normalize(trim_xml_whitespace(&self.source))?;
        let value = normalized
            .strip_prefix("child::")
            .or_else(|| normalized.strip_prefix("attribute::"))
            .unwrap_or(&normalized);
        let value = value.strip_prefix('@').unwrap_or(value);
        let single_step = !value.contains(['/', '[', '|', '(', ')']);
        let node_test = pattern_node_test(value);
        Ok(
            if value == "*" || node_test == Some(PatternNodeTest::Generic) {
                -0.5
            // XSLT 1.0 section 5.5 assigns -0.25 only to a single NCName:* StepPattern;
            // a LocationPath containing that step has the complex-pattern priority 0.5.
            // https://www.w3.org/TR/1999/REC-xslt-19991116#conflict
            } else if single_step && value.ends_with(":*") {
                -0.25
            } else if single_step
                || node_test == Some(PatternNodeTest::ProcessingInstructionWithTarget)
            {
                0.0
            } else {
                0.5
            },
        )
    }
}

fn contains_variable_reference(source: &str) -> bool {
    let mut quote = None;
    for character in source.chars() {
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
        } else if matches!(character, '\'' | '"') {
            quote = Some(character);
        } else if character == '$' {
            return true;
        }
    }
    false
}

fn validate_xpath_prefixes(
    source: &str,
    namespaces: &[(String, String)],
    workspace: CompileWorkspace<'_>,
) -> Result<()> {
    let mut characters = source.char_indices().peekable();
    let mut quote = None;
    while let Some((start, character)) = characters.next() {
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
            continue;
        }
        if !is_ncname_start(character) {
            continue;
        }
        while characters
            .peek()
            .is_some_and(|(_, next)| is_ncname_char(*next))
        {
            characters.next();
        }
        let Some(&(end, ':')) = characters.peek() else {
            continue;
        };
        let mut following = characters.clone();
        following.next();
        if !following
            .next()
            .is_some_and(|(_, next)| next == '*' || is_ncname_start(next))
        {
            continue;
        }
        let prefix = &source[start..end];
        if prefix != "xml" && !namespaces.iter().any(|(declared, _)| declared == prefix) {
            return Err(workspace.static_error(format_args!(
                "XPath expression `{source}` uses unbound namespace prefix `{prefix}`"
            )));
        }
        characters.next();
    }
    Ok(())
}

pub(crate) fn normalize_xpath_for_sxd(source: &str) -> Cow<'_, str> {
    // XPath 1.0 §3.7 defines whitespace as only XML S characters:
    // https://www.w3.org/TR/1999/REC-xpath-19991116/#exprlex
    if !source.chars().any(super::lexical::is_xml_whitespace) && !source.contains('*') {
        return Cow::Borrowed(source);
    }
    let mut length = 0usize;
    let changed = visit_normalized_xpath(source, |part| length += part.len());
    if !changed {
        return Cow::Borrowed(source);
    }
    let mut output = String::with_capacity(length);
    visit_normalized_xpath(source, |part| output.push_str(part));
    debug_assert_eq!(output.len(), length);
    Cow::Owned(output)
}

/// Exact length `normalize_xpath_for_sxd` allocates for `source`, or `None` when it borrows,
/// measured without allocating.
pub(crate) fn normalized_xpath_len(source: &str) -> Option<usize> {
    if !source.chars().any(super::lexical::is_xml_whitespace) && !source.contains('*') {
        return None;
    }
    let mut length = 0usize;
    visit_normalized_xpath(source, |part| length += part.len()).then_some(length)
}

// The measuring and writing passes share token handling; neither materializes a character array.
fn visit_normalized_xpath(source: &str, mut emit: impl FnMut(&str)) -> bool {
    let mut characters = source.char_indices().peekable();
    let mut quote = None;
    let mut previous = None;
    let mut previous_non_whitespace = None;
    let mut changed = false;
    while let Some((index, character)) = characters.next() {
        let literal = &source[index..index + character.len_utf8()];
        if let Some(active) = quote {
            emit(literal);
            previous = Some(character);
            if !is_xml_whitespace(character) {
                previous_non_whitespace = Some(character);
            }
            if character == active {
                quote = None;
            }
            continue;
        }
        if matches!(character, '\'' | '"') {
            quote = Some(character);
            emit(literal);
            previous = Some(character);
            previous_non_whitespace = Some(character);
            continue;
        }
        if is_xml_whitespace(character)
            && previous.is_some_and(|character| character == ':' || is_ncname_char(character))
        {
            let mut following = characters.clone();
            while following
                .peek()
                .is_some_and(|(_, next)| is_xml_whitespace(*next))
            {
                following.next();
            }
            let suffix = following
                .peek()
                .map_or("", |(offset, _)| &source[*offset..]);
            if suffix.starts_with('(') || suffix.starts_with("::") {
                characters = following;
                changed = true;
                continue;
            }
        }
        if character == ':' && characters.peek().is_some_and(|(_, next)| *next == ':') {
            emit("::");
            previous = Some(':');
            previous_non_whitespace = Some(':');
            characters.next();
            while characters
                .peek()
                .is_some_and(|(_, next)| is_xml_whitespace(*next))
            {
                characters.next();
                changed = true;
            }
            continue;
        }
        if character == '*' && matches!(previous_non_whitespace, Some('(' | ',')) {
            let next = characters
                .clone()
                .find(|(_, next)| !is_xml_whitespace(*next));
            if matches!(next, Some((_, ')' | ','))) {
                emit("child::*");
                previous = Some('*');
                previous_non_whitespace = Some('*');
                changed = true;
                continue;
            }
        }
        emit(literal);
        previous = Some(character);
        if !is_xml_whitespace(character) {
            previous_non_whitespace = Some(character);
        }
    }
    changed
}

fn split_pattern_branches(source: &str) -> impl Iterator<Item = &str> {
    split_top_level(source, '|')
}

// The caller has normalized and reserved the input; the pattern grammar scans borrow it.
fn validate_xslt_pattern_branch(branch: &str, workspace: CompileWorkspace<'_>) -> Result<()> {
    if branch == "/" {
        return Ok(());
    }
    let relative = if let Some(relative) = strip_id_key_pattern(branch, workspace)? {
        if relative.is_empty() {
            return Ok(());
        }
        relative
            .strip_prefix("//")
            .or_else(|| relative.strip_prefix('/'))
            .ok_or_else(|| invalid_match_pattern(branch, workspace))?
    } else {
        branch
            .strip_prefix("//")
            .or_else(|| branch.strip_prefix('/'))
            .unwrap_or(branch)
    };
    validate_pattern_steps(relative).ok_or_else(|| invalid_match_pattern(branch, workspace))?;
    Ok(())
}

fn strip_id_key_pattern<'a>(
    branch: &'a str,
    workspace: CompileWorkspace<'_>,
) -> Result<Option<&'a str>> {
    let (name, expected_arguments) = if branch.starts_with("id(") {
        ("id", 1)
    } else if branch.starts_with("key(") {
        ("key", 2)
    } else {
        return Ok(None);
    };
    let open = name.len();
    let Some(close) = matching_delimiter(branch, open, '(', ')') else {
        return Err(invalid_match_pattern(branch, workspace));
    };
    let mut count = 0;
    for argument in split_top_level(&branch[open + 1..close], ',') {
        count += 1;
        if count > expected_arguments || !is_xpath_literal(argument) {
            return Err(invalid_match_pattern(branch, workspace));
        }
    }
    if count != expected_arguments {
        return Err(invalid_match_pattern(branch, workspace));
    }
    Ok(Some(branch[close + 1..].trim_matches(is_xml_whitespace)))
}

#[expect(
    clippy::expect_used,
    reason = "the path separator is taken only after a peek found it"
)]
fn validate_pattern_steps(source: &str) -> Option<()> {
    if trim_xml_whitespace(source).is_empty() {
        return None;
    }
    let mut start = 0usize;
    let mut brackets = 0usize;
    let mut parentheses = 0usize;
    let mut quote = None;
    let mut characters = source.char_indices().peekable();
    while let Some((index, character)) = characters.next() {
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '[' => brackets = brackets.checked_add(1)?,
            ']' => brackets = brackets.checked_sub(1)?,
            '(' => parentheses = parentheses.checked_add(1)?,
            ')' => parentheses = parentheses.checked_sub(1)?,
            '/' if brackets == 0 && parentheses == 0 => {
                let step = trim_xml_whitespace(&source[start..index]);
                if step.is_empty() || !valid_pattern_step(step) {
                    return None;
                }
                if characters.peek().is_some_and(|(_, next)| *next == '/') {
                    let (second, _) = characters.next().expect("peeked path separator exists");
                    start = second + 1;
                } else {
                    start = index + 1;
                }
            }
            _ => {}
        }
    }
    if quote.is_some() || brackets != 0 || parentheses != 0 {
        return None;
    }
    let final_step = trim_xml_whitespace(&source[start..]);
    if final_step.is_empty() || !valid_pattern_step(final_step) {
        return None;
    }
    Some(())
}

fn valid_pattern_step(step: &str) -> bool {
    let predicate_start = first_top_level_character(step, '[').unwrap_or(step.len());
    let node_test = trim_xml_whitespace(&step[..predicate_start]);
    if !valid_pattern_node_test(node_test) {
        return false;
    }
    let mut remainder = trim_xml_whitespace(&step[predicate_start..]);
    while !remainder.is_empty() {
        if !remainder.starts_with('[') {
            return false;
        }
        let Some(close) = matching_delimiter(remainder, 0, '[', ']') else {
            return false;
        };
        if trim_xml_whitespace(&remainder[1..close]).is_empty() {
            return false;
        }
        remainder = trim_xml_whitespace(&remainder[close + 1..]);
    }
    true
}

fn valid_pattern_node_test(node_test: &str) -> bool {
    let (node_test, explicit_axis) = match node_test.split_once("::") {
        Some((axis, test))
            if matches!(axis.trim_matches(is_xml_whitespace), "child" | "attribute") =>
        {
            (test.trim_matches(is_xml_whitespace), true)
        }
        Some(_) => return false,
        None => (node_test, false),
    };
    if explicit_axis && node_test.starts_with('@') {
        return false;
    }
    let node_test = strip_xpath_attribute_axis(node_test).unwrap_or(node_test);
    if node_test == "*" || is_lexical_qname(node_test) {
        return true;
    }
    if node_test.strip_suffix(":*").is_some_and(is_ncname) {
        return true;
    }
    pattern_node_test(node_test).is_some()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PatternNodeTest {
    Generic,
    ProcessingInstructionWithTarget,
}

fn pattern_node_test(value: &str) -> Option<PatternNodeTest> {
    // XPath 1.0 section 3.7 permits ExprWhitespace between grammar tokens, including before `)`.
    // https://www.w3.org/TR/1999/REC-xpath-19991116/#exprlex
    let open = value.find('(')?;
    let close = value.strip_suffix(')')?;
    let name = trim_xml_whitespace(&value[..open]);
    let argument = trim_xml_whitespace(&close[open + 1..]);
    match (name, argument) {
        ("node" | "text" | "comment" | "processing-instruction", "") => {
            Some(PatternNodeTest::Generic)
        }
        ("processing-instruction", argument) if is_xpath_literal(argument) => {
            Some(PatternNodeTest::ProcessingInstructionWithTarget)
        }
        _ => None,
    }
}

fn first_top_level_character(source: &str, needle: char) -> Option<usize> {
    let mut parentheses = 0usize;
    let mut quote = None;
    for (index, character) in source.char_indices() {
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '(' => parentheses += 1,
            ')' => parentheses = parentheses.saturating_sub(1),
            _ if character == needle && parentheses == 0 => return Some(index),
            _ => {}
        }
    }
    None
}

fn matching_delimiter(source: &str, open: usize, left: char, right: char) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote = None;
    for (index, character) in source.char_indices().filter(|(index, _)| *index >= open) {
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            value if value == left => depth += 1,
            value if value == right => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_top_level(source: &str, separator: char) -> impl Iterator<Item = &str> {
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote = None;
    let mut characters = source.char_indices();
    let mut finished = false;
    std::iter::from_fn(move || {
        if finished {
            return None;
        }
        for (index, character) in characters.by_ref() {
            if let Some(active) = quote {
                if character == active {
                    quote = None;
                }
                continue;
            }
            match character {
                '\'' | '"' => quote = Some(character),
                '(' | '[' => depth += 1,
                ')' | ']' => depth = depth.saturating_sub(1),
                value if value == separator && depth == 0 => {
                    let part = source[start..index].trim_matches(is_xml_whitespace);
                    start = index + character.len_utf8();
                    return Some(part);
                }
                _ => {}
            }
        }
        finished = true;
        Some(source[start..].trim_matches(is_xml_whitespace))
    })
}

fn is_xpath_literal(value: &str) -> bool {
    xpath_string_literal(value).is_some()
}

fn invalid_match_pattern(pattern: &str, workspace: CompileWorkspace<'_>) -> Error {
    workspace.static_error(format_args!(
        "invalid XSLT 1.0 match pattern `{pattern}`: expected a Pattern location path"
    ))
}

impl NameTest {
    pub(crate) fn matches(&self, name: &ExpandedName) -> bool {
        self.local.as_ref().is_none_or(|local| local == &name.local)
            && match &self.namespace {
                NamespaceTest::Any => true,
                NamespaceTest::None => name.namespace.is_none(),
                NamespaceTest::Exact(namespace) => {
                    name.namespace.as_deref() == Some(namespace.as_str())
                }
            }
    }

    pub(crate) const fn priority(&self) -> i8 {
        match (&self.namespace, &self.local) {
            (NamespaceTest::Any | NamespaceTest::None, None) => -2,
            (NamespaceTest::Exact(_), None) => -1,
            (_, Some(_)) => 0,
        }
    }
}

fn alias_namespace(node: roxmltree::Node<'_, '_>, prefix: &str) -> Result<Option<String>> {
    if prefix == "#default" {
        return Ok(node.lookup_namespace_uri(None).map(str::to_owned));
    }
    // Namespaces in XML 1.0 section 3: the prefix xml is bound by
    // definition, with no declaration the parser would report.
    if prefix == "xml" {
        return Ok(Some("http://www.w3.org/XML/1998/namespace".to_owned()));
    }
    node.lookup_namespace_uri(Some(prefix))
        .map(|uri| Some(uri.to_owned()))
        .ok_or_else(|| Error::Static(format!("namespace-alias prefix {prefix} is not bound")))
}

fn parse_namespace_alias(
    node: roxmltree::Node<'_, '_>,
    precedence: usize,
) -> Result<NamespaceAlias> {
    let stylesheet_prefix = required_attr(node, "stylesheet-prefix")?;
    let result_prefix = required_attr(node, "result-prefix")?;
    let stylesheet_namespace = alias_namespace(node, stylesheet_prefix)?;
    let result_namespace = alias_namespace(node, result_prefix)?;
    Ok(NamespaceAlias {
        stylesheet_namespace: stylesheet_namespace.map(Arc::from),
        output_prefix: (result_prefix != "#default").then(|| result_prefix.to_owned()),
        result_namespace,
        precedence,
    })
}

fn merge_namespace_alias(
    aliases: &mut Vec<NamespaceAlias>,
    index: &mut HashMap<Option<Arc<str>>, usize>,
    incoming: NamespaceAlias,
) {
    let Some(existing_index) = index.get(&incoming.stylesheet_namespace).copied() else {
        index.insert(incoming.stylesheet_namespace.clone(), aliases.len());
        aliases.push(incoming);
        return;
    };
    let existing = &aliases[existing_index];
    if existing.precedence > incoming.precedence {
        return;
    }
    // XSLT 1.0 section 7.1.1 permits equal-precedence recovery by selecting the last declaration.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#literal-result-element
    aliases[existing_index] = incoming;
}

#[derive(Default)]
struct OutputPropertyPrecedence {
    method: Option<usize>,
    version: Option<usize>,
    encoding: Option<usize>,
    omit_xml_declaration: Option<usize>,
    standalone: Option<usize>,
    doctype_public: Option<usize>,
    doctype_system: Option<usize>,
    indent: Option<usize>,
    media_type: Option<usize>,
}

struct ActiveResource {
    document_id: StylesheetDocumentId,
    fragment: Option<Box<str>>,
}

struct CompileState {
    budget: CompileBudget,
    templates: Vec<Template>,
    globals: Vec<GlobalVariable>,
    output: OutputDefinition,
    output_precedence: OutputPropertyPrecedence,
    whitespace: Vec<(NameTest, bool, usize, usize)>,
    keys: Vec<KeyDeclaration>,
    decimal_formats: Vec<DecimalFormat>,
    namespace_aliases: Vec<NamespaceAlias>,
    namespace_alias_index: HashMap<Option<Arc<str>>, usize>,
    attribute_sets: Vec<AttributeSet>,
    functions: Vec<ExsltFunction>,
    resources: Vec<ResourceIdentity>,
    active_resources: Vec<ActiveResource>,
    resolved_requests: HashMap<ResolveRequest, Arc<ResolvedResource>>,
    resolved_identities: HashMap<ResourceIdentity, ResolvedIdentity>,
    module_sources: HashMap<ResourceIdentity, Arc<String>>,
    module_documents: HashMap<StylesheetDocumentId, ModuleDocument>,
    prepaid_module_passes: HashMap<StylesheetDocumentId, usize>,
    local_module_uses: HashMap<(StylesheetDocumentId, roxmltree::NodeId), usize>,
    imported_modules: usize,
    stylesheet_bytes: usize,
    owned_bytes: usize,
    xpath_owned_bytes: Cell<usize>,
    xpath_slots: Cell<usize>,
    parse_work: ParseWork,
    /// The static bases of each module document open for compilation, innermost last.
    static_bases: Vec<Rc<StaticBases>>,
    /// The `xml:base` values the principal's base URI already resolved.
    principal_base_components: usize,
    /// How the compiler handles an unbound prefix in a namespace prefix list,
    /// which the `xml:base` walks classify elements by too.
    prefix_lists: UnboundPrefixLists,
    precedence: usize,
    order: usize,
}
impl CompileState {
    /// The `xml:base` values the base URI of the document being compiled
    /// already resolved: the principal's, or none for a fetched module, whose
    /// base is its own URI.
    fn document_base_components(&self) -> usize {
        if self.current_stylesheet_document() == StylesheetDocumentId::PRINCIPAL {
            self.principal_base_components
        } else {
            0
        }
    }

    /// The static bases of the module document being compiled.
    fn static_bases(&self) -> Rc<StaticBases> {
        self.static_bases.last().cloned().unwrap_or_default()
    }

    /// The static base URI of `node`, in the module document being compiled.
    fn static_base(&self, node: roxmltree::Node<'_, '_>) -> StaticBase {
        self.static_bases
            .last()
            .map_or_else(StaticBase::default, |bases| bases.of(node))
    }
    fn workspace(&self) -> CompileWorkspace<'_> {
        CompileWorkspace {
            limit: self.budget.owned_bytes,
            occupied: self.owned_bytes,
            retained: &self.xpath_owned_bytes,
            xpath_slots: &self.xpath_slots,
        }
    }
    fn new(mut budget: CompileBudget, stylesheet_bytes: usize) -> Self {
        budget.recursion_depth = budget.recursion_depth.min(COMPILE_RECURSION_DEPTH_CEILING);
        Self {
            budget,
            templates: vec![],
            globals: vec![],
            output: OutputDefinition::default(),
            output_precedence: OutputPropertyPrecedence::default(),
            whitespace: vec![],
            keys: vec![],
            decimal_formats: vec![],
            namespace_aliases: vec![],
            namespace_alias_index: HashMap::new(),
            attribute_sets: vec![],
            functions: vec![],
            resources: vec![],
            active_resources: vec![],
            resolved_requests: HashMap::new(),
            resolved_identities: HashMap::new(),
            module_sources: HashMap::new(),
            module_documents: HashMap::new(),
            prepaid_module_passes: HashMap::new(),
            local_module_uses: HashMap::new(),
            imported_modules: 0,
            stylesheet_bytes,
            owned_bytes: 0,
            xpath_owned_bytes: Cell::new(0),
            xpath_slots: Cell::new(0),
            parse_work: ParseWork::of(budget.parse_work_bytes, budget.xml_base, budget.work_bytes),
            static_bases: Vec::new(),
            principal_base_components: 0,
            prefix_lists: UnboundPrefixLists::Reject,
            precedence: 0,
            order: 0,
        }
    }
    fn next_precedence(&mut self) -> usize {
        self.precedence += 1;
        self.precedence
    }
    fn next_order(&mut self) -> usize {
        self.order += 1;
        self.order
    }

    fn current_stylesheet_document(&self) -> StylesheetDocumentId {
        self.active_resources
            .last()
            .map_or(StylesheetDocumentId::PRINCIPAL, |active| active.document_id)
    }

    fn current_module_document(&self) -> Option<&Document> {
        self.module_documents
            .get(&self.current_stylesheet_document())
            .map(|module| &module.document)
    }
    fn charge_owned(&mut self, amount: usize) -> Result<()> {
        let workspace = self.workspace().reserve(amount)?;
        self.owned_bytes = workspace.occupied;
        Ok(())
    }
    fn record_prepaid_module_pass(&mut self) -> Result<()> {
        let document_id = self.current_stylesheet_document();
        let previous = self.prepaid_module_passes.get(&document_id).copied();
        let next = previous.unwrap_or(0).checked_add(1).ok_or(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            limit: self.budget.owned_bytes,
            actual: usize::MAX,
        })?;
        if previous.is_none() {
            self.charge_owned(hash_entry_storage::<StylesheetDocumentId, usize>())?;
        }
        self.prepaid_module_passes.insert(document_id, next);
        Ok(())
    }
    fn charge_local_module_ir(&mut self, target: roxmltree::Node<'_, '_>) -> Result<()> {
        let document_id = self.current_stylesheet_document();
        let key = (document_id, target.id());
        let previous = self.local_module_uses.get(&key).copied();
        let next = previous.unwrap_or(0).checked_add(1).ok_or(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            limit: self.budget.owned_bytes,
            actual: usize::MAX,
        })?;
        if next
            > self
                .prepaid_module_passes
                .get(&document_id)
                .copied()
                .unwrap_or(0)
        {
            self.charge_owned(estimate_compiled_owned_bytes_for_nodes(
                target.descendants(),
            ))?;
        }
        if previous.is_none() {
            self.charge_owned(hash_entry_storage::<
                (StylesheetDocumentId, roxmltree::NodeId),
                usize,
            >())?;
        }
        self.local_module_uses.insert(key, next);
        Ok(())
    }
    fn remaining_owned_bytes(&self) -> usize {
        self.workspace().remaining()
    }
    #[expect(
        clippy::expect_used,
        reason = "only workspace charged before is released, which the count holds"
    )]
    fn release_owned(&mut self, amount: usize) {
        self.owned_bytes = self
            .owned_bytes
            .checked_sub(amount)
            .expect("released compiler workspace was previously charged");
    }
    fn push_active_resource(&mut self, resource: ActiveResource) -> Result<()> {
        if self.active_resources.len() == self.active_resources.capacity() {
            let old_capacity = self.active_resources.capacity();
            let target_capacity = old_capacity.saturating_add(old_capacity.max(4));
            let target_bytes =
                target_capacity.saturating_mul(std::mem::size_of::<ActiveResource>());
            self.charge_owned(target_bytes)?;

            let mut replacement = Vec::new();
            if let Err(error) = replacement.try_reserve_exact(target_capacity) {
                self.release_owned(target_bytes);
                return Err(Error::Static(format!(
                    "failed to reserve active stylesheet module storage: {error}"
                )));
            }
            let actual_bytes = replacement
                .capacity()
                .saturating_mul(std::mem::size_of::<ActiveResource>());
            if actual_bytes > target_bytes {
                if let Err(error) = self.charge_owned(actual_bytes - target_bytes) {
                    self.release_owned(target_bytes);
                    return Err(error);
                }
            } else {
                self.release_owned(target_bytes - actual_bytes);
            }

            replacement.append(&mut self.active_resources);
            std::mem::swap(&mut self.active_resources, &mut replacement);
            self.release_owned(
                replacement
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ActiveResource>()),
            );
        }
        self.active_resources.push(resource);
        Ok(())
    }
    fn charge_stylesheet(&mut self, amount: usize) -> Result<()> {
        self.stylesheet_bytes = self
            .stylesheet_bytes
            .checked_add(amount)
            .ok_or(Error::Budget {
                kind: BudgetKind::StylesheetBytes,
                limit: self.budget.stylesheet_bytes,
                actual: usize::MAX,
            })?;
        ensure(
            BudgetKind::StylesheetBytes,
            self.budget.stylesheet_bytes,
            self.stylesheet_bytes,
        )
    }
    /// The most octets a module may be read with: what is left of the
    /// stylesheet size and of the workspace before the resolver transfers it.
    fn module_offer(&self) -> usize {
        self.budget
            .stylesheet_bytes
            .saturating_sub(self.stylesheet_bytes)
            .min(self.remaining_owned_bytes())
    }

    /// The refusal of a module read that failed with `error`, its request's
    /// `request_owned_bytes` released. A read refused past its offer counts
    /// its own octets, so it is refused as a response of that length would
    /// be, in compiling's units.
    fn failed_read(&mut self, error: Error, offered: usize, request_owned_bytes: usize) -> Error {
        if let Error::Budget {
            kind: BudgetKind::OwnedBytes,
            actual,
            ..
        } = error
            && let Err(refusal) = self.admit_offered(actual, offered, request_owned_bytes)
        {
            return refusal;
        }
        self.release_owned(request_owned_bytes);
        error
    }

    /// Refuses a response of `bytes` past `offered`, whatever its identity:
    /// one the operation already read under another URI is held to its
    /// offer too. A refusal releases the request's `request_owned_bytes`.
    fn admit_offered(
        &mut self,
        bytes: usize,
        offered: usize,
        request_owned_bytes: usize,
    ) -> Result<()> {
        if bytes <= offered {
            return Ok(());
        }
        // Measured while the request's storage still counts, as it did when
        // the offer was made, so the refusal names a total past the limit.
        let refusal = self
            .check_stylesheet(bytes)
            .err()
            .unwrap_or_else(|| Error::Budget {
                kind: BudgetKind::OwnedBytes,
                limit: self.budget.owned_bytes,
                actual: self
                    .owned_bytes
                    .saturating_add(self.xpath_owned_bytes.get())
                    .saturating_add(bytes),
            });
        self.release_owned(request_owned_bytes);
        Err(refusal)
    }

    fn check_stylesheet(&self, amount: usize) -> Result<()> {
        ensure(
            BudgetKind::StylesheetBytes,
            self.budget.stylesheet_bytes,
            self.stylesheet_bytes.saturating_add(amount),
        )
    }
    fn add_whitespace_declaration(
        &mut self,
        node: roxmltree::Node<'_, '_>,
        precedence: usize,
    ) -> Result<()> {
        // XSLT 1.0 section 3.4 gives both declarations an EMPTY content model.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#strip
        require_empty_instruction(node)?;
        let preserve = node.tag_name().name() == "preserve-space";
        let elements = required_attr(node, "elements")?;
        let mut name_tests = elements.split_ascii_whitespace().peekable();
        if name_tests.peek().is_none() {
            return Err(Error::Static(format!(
                "xsl:{} elements must contain at least one name test",
                node.tag_name().name()
            )));
        }
        for token in name_tests {
            let order = self.next_order();
            self.whitespace
                .push((NameTest::parse(token, node)?, preserve, precedence, order));
        }
        Ok(())
    }

    fn add_key_declaration(&mut self, node: roxmltree::Node<'_, '_>) -> Result<()> {
        // XSLT 1.0 section 12.2 defines xsl:key with an EMPTY content model.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#key
        require_empty_instruction(node)?;
        let match_pattern = required_attr(node, "match")?;
        let use_expression = required_attr(node, "use")?;
        validate_key_dependency_expression(
            "match",
            match_pattern,
            self.workspace().pending_source(match_pattern, node),
        )?;
        validate_key_dependency_expression(
            "use",
            use_expression,
            self.workspace().pending_source(use_expression, node),
        )?;
        self.keys.push(KeyDeclaration {
            name: required_qname_attr(node, "name")?,
            match_pattern: Pattern::new(
                match_pattern,
                node,
                (
                    self.static_base(node).uri,
                    self.current_stylesheet_document(),
                ),
                self.workspace(),
            )?,
            use_expression: Expression::new(
                use_expression,
                node,
                self.static_base(node).uri,
                self.current_stylesheet_document(),
                self.budget.recursion_depth,
                self.workspace(),
            )?,
        });
        Ok(())
    }

    fn cache_module_document<R: super::Resolver + ?Sized>(
        &mut self,
        resource: &Arc<ResolvedResource>,
        document_id: StylesheetDocumentId,
        resolver: &R,
    ) -> Result<()> {
        self.charge_owned(module_document_cache_entry_bytes())?;
        let source = resource_source(resource, self)?;
        // The resolver's XML input rules run within what compiling still has,
        // and their passes are its parser work.
        let admitted = resolver.admit_xml(
            source.as_str(),
            super::XmlAdmissionLimits {
                parse_work_bytes: self.parse_work.remaining(),
                owned_bytes: self.remaining_owned_bytes(),
            },
        );
        let admitted = self.parse_work.charge_reported(admitted);
        // The check's storage refusal counts from the workspace it was
        // offered; compiling's counts what it already holds too.
        if let Err(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            actual,
            ..
        }) = admitted
        {
            self.charge_owned(actual)?;
            self.release_owned(actual);
        }
        admitted?;
        let document =
            // A fetched module's base is its own URI, which no xml:base resolved.
            parse_semantic_document_metered(
                source.as_str(),
                (Some(&resource.canonical_uri), 0),
                self,
            )?;
        self.module_documents.insert(
            document_id,
            ModuleDocument {
                id: document_id,
                document,
            },
        );
        self.resolved_identities.insert(
            resource.identity.clone(),
            ResolvedIdentity {
                resource: Arc::clone(resource),
                document_id,
            },
        );
        self.resources.push(resource.identity.clone());
        Ok(())
    }

    fn named_template_index(&mut self) -> Result<HashMap<ExpandedName, usize>> {
        self.templates
            .sort_by_key(|template| (template.precedence, template.order));
        let named_count = self
            .templates
            .iter()
            .filter(|template| template.name.is_some())
            .count();
        let named_workspace =
            named_count.saturating_mul(hash_entry_storage::<(&ExpandedName, usize), ()>());
        self.charge_owned(named_workspace)?;
        let mut named = HashSet::new();
        let named_result = (|| {
            for template in self
                .templates
                .iter()
                .filter(|template| template.name.is_some())
            {
                if !named.insert((template.name.as_ref(), template.precedence)) {
                    return Err(Error::Static(
                        "duplicate named template at equal import precedence".into(),
                    ));
                }
            }
            Ok(())
        })();
        drop(named);
        self.release_owned(named_workspace);
        named_result?;
        let named_index_bytes = self.templates.iter().fold(0usize, |total, template| {
            total.saturating_add(template.name.as_ref().map_or(0, |name| {
                hash_entry_storage::<ExpandedName, usize>()
                    .saturating_add(name.local.len())
                    .saturating_add(name.namespace.as_ref().map_or(0, String::len))
            }))
        });
        self.charge_owned(named_index_bytes)?;
        let mut named_template_index: HashMap<ExpandedName, usize> =
            HashMap::with_capacity(named_count);
        for (index, template) in self.templates.iter().enumerate() {
            let Some(name) = &template.name else {
                continue;
            };
            match named_template_index.entry(name.clone()) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    let selected = &self.templates[*entry.get()];
                    if (template.precedence, template.order) > (selected.precedence, selected.order)
                    {
                        entry.insert(index);
                    }
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(index);
                }
            }
        }
        let actual_named_index_bytes = named_template_index.iter().fold(
            named_template_index
                .len()
                .saturating_mul(hash_entry_storage::<ExpandedName, usize>()),
            |total, (name, _)| {
                total
                    .saturating_add(name.local.len())
                    .saturating_add(name.namespace.as_ref().map_or(0, String::len))
            },
        );
        self.release_owned(named_index_bytes.saturating_sub(actual_named_index_bytes));
        Ok(named_template_index)
    }

    fn function_names(&mut self) -> Result<HashSet<ExpandedName>> {
        let validation_workspace = self
            .functions
            .len()
            .saturating_mul(hash_entry_storage::<(&ExpandedName, usize), ()>());
        self.charge_owned(validation_workspace)?;
        let mut functions = HashSet::with_capacity(self.functions.len());
        let validation = (|| {
            for function in &self.functions {
                if !functions.insert((&function.name, function.precedence)) {
                    return Err(Error::Static(format!(
                        "duplicate EXSLT function {} at equal import precedence",
                        function.name.local
                    )));
                }
            }
            Ok(())
        })();
        drop(functions);
        self.release_owned(validation_workspace);
        validation?;
        let index_bytes = self.functions.iter().fold(
            self.functions
                .len()
                .saturating_mul(hash_entry_storage::<ExpandedName, ()>()),
            |total, function| {
                total
                    .saturating_add(function.name.local.len())
                    .saturating_add(function.name.namespace.as_ref().map_or(0, String::len))
            },
        );
        self.charge_owned(index_bytes)?;
        Ok(self
            .functions
            .iter()
            .map(|function| function.name.clone())
            .collect())
    }

    /// The names the globals bind, each once, charged as kept: a dynamic
    /// evaluation looks a name up here rather than scanning the globals.
    fn global_names(&mut self) -> Result<HashSet<ExpandedName>> {
        // The table is sized for every global; a name an override shares
        // with the global it overrides is kept, and charged, once.
        self.charge_owned(
            self.globals
                .len()
                .saturating_mul(hash_entry_storage::<ExpandedName, ()>()),
        )?;
        let mut names = HashSet::new();
        names.try_reserve(self.globals.len()).map_err(|error| {
            Error::Static(format!("failed to reserve global name storage: {error}"))
        })?;
        for index in 0..self.globals.len() {
            let name = &self.globals[index].variable.name;
            if names.contains(name) {
                continue;
            }
            let payload = name
                .local
                .len()
                .saturating_add(name.namespace.as_ref().map_or(0, String::len));
            self.charge_owned(payload)?;
            names.insert(self.globals[index].variable.name.clone());
        }
        Ok(names)
    }

    fn finish(mut self) -> Result<Stylesheet> {
        let named_template_index = self.named_template_index()?;
        let key_name_workspace = self
            .keys
            .len()
            .saturating_mul(hash_entry_storage::<&ExpandedName, ()>());
        let key_name_index_upper = self.keys.len().saturating_mul(std::mem::size_of::<usize>());
        self.charge_owned(key_name_workspace.saturating_add(key_name_index_upper))?;
        let mut key_names = HashSet::with_capacity(self.keys.len());
        let key_name_indices = self
            .keys
            .iter()
            .enumerate()
            .filter_map(|(index, declaration)| key_names.insert(&declaration.name).then_some(index))
            .collect::<Vec<_>>();
        drop(key_names);
        self.release_owned(key_name_workspace);
        let key_name_index_bytes = key_name_indices
            .capacity()
            .saturating_mul(std::mem::size_of::<usize>());
        self.release_owned(key_name_index_upper.saturating_sub(key_name_index_bytes));
        let global_validation_workspace = self
            .globals
            .len()
            .saturating_mul(hash_entry_storage::<(&ExpandedName, usize), ()>());
        self.charge_owned(global_validation_workspace)?;
        let mut globals = HashSet::with_capacity(self.globals.len());
        let global_validation = (|| {
            for global in &self.globals {
                if !globals.insert((&global.variable.name, global.precedence)) {
                    return Err(Error::Static(format!(
                        "duplicate global variable {} at equal import precedence",
                        global.variable.name.local
                    )));
                }
            }
            Ok(())
        })();
        drop(globals);
        self.release_owned(global_validation_workspace);
        global_validation?;
        let function_names = self.function_names()?;
        let global_names = self.global_names()?;
        let named_alias_count = self
            .namespace_aliases
            .iter()
            .filter(|alias| alias.stylesheet_namespace.is_some())
            .count();
        self.charge_owned(
            named_alias_count.saturating_mul(hash_entry_storage::<Arc<str>, usize>()),
        )?;
        let mut namespace_alias_index = HashMap::with_capacity(named_alias_count);
        let mut default_namespace_alias = None;
        for (index, alias) in self.namespace_aliases.iter().enumerate() {
            if let Some(namespace) = &alias.stylesheet_namespace {
                namespace_alias_index.insert(Arc::clone(namespace), index);
            } else {
                default_namespace_alias = Some(index);
            }
        }
        validate_attribute_set_references(
            &self.attribute_sets,
            &self.templates,
            &self.globals,
            &self.functions,
            self.workspace(),
        )?;
        Ok(Stylesheet {
            principal_document: Document::empty(None),
            principal_base_uri: None,
            module_documents: self
                .module_documents
                .into_values()
                .collect::<Vec<_>>()
                .into(),
            templates: self.templates.into(),
            named_template_index: Arc::new(named_template_index),
            globals: self.globals.into(),
            global_names: Arc::new(global_names),
            output: self.output,
            whitespace: self.whitespace.into(),
            keys: self.keys.into(),
            key_name_indices: key_name_indices.into(),
            decimal_formats: self.decimal_formats.into(),
            namespace_aliases: self.namespace_aliases.into(),
            namespace_alias_index: Arc::new(namespace_alias_index),
            default_namespace_alias,
            attribute_sets: self.attribute_sets.into(),
            functions: self.functions.into(),
            function_names: Arc::new(function_names),
            resource_identities: self.resources.into(),
            // Both count live compiled storage admitted against one workspace.
            retained_bytes: self.owned_bytes + self.xpath_owned_bytes.get(),
        })
    }
}

fn validate_attribute_set_references(
    sets: &[AttributeSet],
    templates: &[Template],
    globals: &[GlobalVariable],
    functions: &[ExsltFunction],
    mut workspace: CompileWorkspace<'_>,
) -> Result<()> {
    // One borrowed-name index serves both reference checks and the graph.
    // Its temporary storage coexists with all retained module IR.
    let index_bytes = if sets.is_empty() {
        0
    } else {
        sets.len()
            .max(4)
            .saturating_mul(hash_entry_storage::<&ExpandedName, usize>())
    };
    workspace = workspace.reserve(index_bytes)?;
    let mut indices = HashMap::<&ExpandedName, usize>::with_capacity(sets.len());
    for set in sets {
        let next = indices.len();
        indices.entry(&set.name).or_insert(next);
    }
    let validate_name = |name: &ExpandedName| {
        if indices.contains_key(name) {
            Ok(())
        } else {
            Err(workspace.static_error(format_args!("undefined attribute-set {}", name.local)))
        }
    };

    for set in sets {
        for name in &set.uses {
            validate_name(name)?;
        }
        validate_attribute_sets_in_sequence(&set.attributes, &validate_name)?;
    }
    validate_attribute_set_cycles(sets, &indices, workspace)?;
    for template in templates {
        for parameter in template.params.iter() {
            validate_attribute_sets_in_sequence(&parameter.content, &validate_name)?;
        }
        validate_attribute_sets_in_sequence(&template.body, &validate_name)?;
    }
    for global in globals {
        validate_attribute_sets_in_sequence(&global.variable.content, &validate_name)?;
    }
    for function in functions {
        for parameter in &function.params {
            validate_attribute_sets_in_sequence(&parameter.content, &validate_name)?;
        }
        validate_attribute_sets_in_sequence(&function.body, &validate_name)?;
    }
    Ok(())
}

/// A fixed-capacity validation buffer, admitted before allocation and never grown.
fn validation_buffer<T>(count: usize, workspace: &mut CompileWorkspace<'_>) -> Result<Vec<T>> {
    let bytes = count
        .checked_mul(std::mem::size_of::<T>())
        .ok_or_else(|| workspace.overflow())?;
    *workspace = workspace.reserve(bytes)?;
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(count)
        .map_err(|_| workspace.overflow())?;
    let extra = (buffer.capacity() - count)
        .checked_mul(std::mem::size_of::<T>())
        .ok_or_else(|| workspace.overflow())?;
    *workspace = workspace.reserve(extra)?;
    Ok(buffer)
}

fn validate_attribute_set_cycles(
    sets: &[AttributeSet],
    indices: &HashMap<&ExpandedName, usize>,
    mut workspace: CompileWorkspace<'_>,
) -> Result<()> {
    let nodes = indices.len();
    if nodes == 0 {
        return Ok(());
    }
    let edge_count = sets
        .iter()
        .try_fold(0usize, |sum, set| sum.checked_add(set.uses.len()))
        .ok_or_else(|| workspace.overflow())?;
    if edge_count == 0 {
        return Ok(());
    }
    let mut offsets = validation_buffer::<usize>(nodes + 1, &mut workspace)?;
    offsets.resize(nodes + 1, 0);
    let mut incoming = validation_buffer::<usize>(nodes, &mut workspace)?;
    incoming.resize(nodes, 0);
    let mut targets = validation_buffer::<usize>(edge_count, &mut workspace)?;
    targets.resize(edge_count, 0);
    // This buffer first holds insertion cursors, then the topological frontier.
    let mut ready = validation_buffer::<usize>(nodes, &mut workspace)?;
    for set in sets {
        let source = indices[&set.name];
        offsets[source + 1] += set.uses.len();
        for used in &set.uses {
            let target = indices[used];
            incoming[target] += 1;
        }
    }
    for index in 1..offsets.len() {
        offsets[index] += offsets[index - 1];
    }
    ready.extend_from_slice(&offsets[..nodes]);
    for set in sets {
        let source = indices[&set.name];
        for used in &set.uses {
            targets[ready[source]] = indices[used];
            ready[source] += 1;
        }
    }
    ready.clear();
    for (index, &count) in incoming.iter().enumerate() {
        if count == 0 {
            ready.push(index);
        }
    }
    let mut visited = 0usize;
    while let Some(source) = ready.pop() {
        visited += 1;
        for &target in &targets[offsets[source]..offsets[source + 1]] {
            incoming[target] -= 1;
            if incoming[target] == 0 {
                ready.push(target);
            }
        }
    }
    if visited != indices.len() {
        // XSLT 1.0 section 7.1.4 makes direct and indirect self-use erroneous even when the
        // attribute set is never reached at runtime.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#attribute-sets
        return Err(workspace.static_error(format_args!("attribute-set cycle")));
    }
    Ok(())
}

fn validate_attribute_sets_in_sequence(
    instructions: &[Instruction],
    validate_name: &impl Fn(&ExpandedName) -> Result<()>,
) -> Result<()> {
    for instruction in instructions {
        match instruction {
            Instruction::LiteralElement {
                children,
                attribute_sets,
                ..
            }
            | Instruction::Copy {
                body: children,
                attribute_sets,
                ..
            }
            | Instruction::Element {
                body: children,
                attribute_sets,
                ..
            } => {
                for name in attribute_sets {
                    validate_name(name)?;
                }
                validate_attribute_sets_in_sequence(children, validate_name)?;
            }
            Instruction::ApplyTemplates { parameters, .. }
            | Instruction::CallTemplate { parameters, .. } => {
                for parameter in parameters {
                    validate_attribute_sets_in_sequence(
                        &parameter.variable.content,
                        validate_name,
                    )?;
                }
            }
            Instruction::ForEach { body, .. }
            | Instruction::If { body, .. }
            | Instruction::Attribute { body, .. }
            | Instruction::Processing { body, .. }
            | Instruction::Message { body, .. }
            | Instruction::SecondaryOutput { body, .. }
            | Instruction::ExtensionFallback { body, .. }
            | Instruction::Comment(body)
            | Instruction::FunctionResult { content: body, .. } => {
                validate_attribute_sets_in_sequence(body, validate_name)?;
            }
            Instruction::Choose {
                branches,
                otherwise,
            } => {
                for (_, branch) in branches {
                    validate_attribute_sets_in_sequence(branch, validate_name)?;
                }
                validate_attribute_sets_in_sequence(otherwise, validate_name)?;
            }
            Instruction::Variable(variable) => {
                validate_attribute_sets_in_sequence(&variable.content, validate_name)?;
            }
            Instruction::Text(..)
            | Instruction::ApplyImports
            | Instruction::ValueOf { .. }
            | Instruction::CopyOf { .. }
            | Instruction::Number(_)
            | Instruction::CompatibilityComment(_) => {}
        }
    }
    Ok(())
}

fn estimate_compiled_owned_bytes(document: &roxmltree::Document<'_>) -> usize {
    estimate_compiled_owned_bytes_for_nodes(document.descendants())
}

fn estimate_compiled_owned_bytes_for_nodes<'nodes, 'input: 'nodes>(
    nodes: impl Iterator<Item = roxmltree::Node<'nodes, 'input>>,
) -> usize {
    nodes.fold(0usize, |total, node| {
        // Compilation retains both a normalized semantic node and, conservatively, one IR
        // instruction for each frontend node. Child IDs, attributes, and namespaces live in
        // separately allocated containers and therefore need explicit structural accounting.
        let structural_bytes = std::mem::size_of::<super::Node>()
            .saturating_add(std::mem::size_of::<Instruction>())
            .saturating_add(std::mem::size_of::<super::NodeId>());
        let node_bytes = if node.is_element() {
            let tag = node.tag_name();
            let name_bytes = tag
                .namespace()
                .map_or(0, str::len)
                .saturating_add(tag.name().len());
            let attribute_bytes = node.attributes().fold(0usize, |sum, attribute| {
                sum.saturating_add(std::mem::size_of::<super::Attribute>())
                    .saturating_add(attribute.namespace().map_or(0, str::len))
                    .saturating_add(attribute.name().len())
                    .saturating_add(attribute.value().len())
            });
            let namespace_bytes = node.namespaces().fold(0usize, |sum, namespace| {
                sum.saturating_add(std::mem::size_of::<super::Namespace>())
                    .saturating_add(namespace.name().map_or(0, str::len))
                    .saturating_add(namespace.uri().len())
            });
            // XPath namespace snapshots are charged at their actual construction sites, not
            // once per element: patterns copy them and expressions may share them through Arc.
            // Static base URIs are shared too, one string per module and per xml:base
            // declaration, charged once when the module's static bases are resolved.
            structural_bytes
                .saturating_add(name_bytes)
                .saturating_add(attribute_bytes)
                .saturating_add(namespace_bytes)
        } else {
            structural_bytes.saturating_add(node.text().map_or(0, str::len))
        };
        total.saturating_add(node_bytes)
    })
}

fn with_frontend_document<T>(
    xml: &str,
    state: &mut CompileState,
    consume: impl FnOnce(&roxmltree::Document<'_>, &mut CompileState) -> Result<T>,
) -> Result<T> {
    let lexical_reserved = parser_workspace_bytes(xml);
    state.charge_owned(lexical_reserved)?;
    let limit = state.remaining_owned_bytes();
    let prepared = match prepare_xml_frontend_bounded(
        xml,
        limit,
        state.budget.recursion_depth,
        &mut state.parse_work,
    )
    .and_then(|prepared| {
        state.parse_work.charge(prepared.len())?;
        Ok(prepared)
    }) {
        Ok(prepared) => prepared,
        Err(error) => {
            state.release_owned(lexical_reserved);
            return Err(error);
        }
    };
    let expanded_owned_bytes = match &prepared {
        Cow::Borrowed(_) => 0,
        Cow::Owned(expanded) => expanded.capacity(),
    };
    if let Err(error) = state.charge_owned(expanded_owned_bytes) {
        state.release_owned(lexical_reserved);
        return Err(error);
    }
    let expanded_workspace = parser_workspace_bytes(prepared.as_ref());
    let additional_workspace = expanded_workspace.saturating_sub(lexical_reserved);
    if let Err(error) = state.charge_owned(additional_workspace) {
        state.release_owned(expanded_owned_bytes);
        state.release_owned(lexical_reserved);
        return Err(error);
    }
    let result = roxmltree::Document::parse(prepared.as_ref())
        .map_err(|error| Error::Xml(error.to_string()))
        .and_then(|document| consume(&document, state));
    state.release_owned(additional_workspace);
    state.release_owned(expanded_owned_bytes);
    state.release_owned(lexical_reserved);
    result
}

fn with_compiler_document<T>(
    xml: &str,
    base_uri: Option<&str>,
    state: &mut CompileState,
    compile: impl FnOnce(&roxmltree::Document<'_>, &mut CompileState) -> Result<T>,
) -> Result<T> {
    with_frontend_document(xml, state, |document, state| {
        // A full-document estimate prepays one IR copy for every embedded subtree.
        state.charge_owned(estimate_compiled_owned_bytes(document))?;
        state.record_prepaid_module_pass()?;
        with_static_bases(document, base_uri, state, |state| compile(document, state))
    })
}

// Module IR is precharged; XPath-owned namespace/reference copies are charged when constructed.
// All snapshots share that retained counter, while lexical parser reservations are scoped and
// reusable. No XPath object retains a borrow of this compile-only accounting state.
#[derive(Debug, Clone, Copy)]
struct CompileWorkspace<'a> {
    limit: usize,
    occupied: usize,
    retained: &'a Cell<usize>,
    /// Slots already given to prepared expressions of this stylesheet.
    xpath_slots: &'a Cell<usize>,
}

impl CompileWorkspace<'_> {
    fn overflow(self) -> Error {
        Error::Budget {
            kind: BudgetKind::OwnedBytes,
            limit: self.limit,
            actual: usize::MAX,
        }
    }

    fn reserve(self, bytes: usize) -> Result<Self> {
        let occupied = self
            .occupied
            .checked_add(bytes)
            .ok_or_else(|| self.overflow())?;
        let actual = occupied
            .checked_add(self.retained.get())
            .ok_or_else(|| self.overflow())?;
        ensure(BudgetKind::OwnedBytes, self.limit, actual)?;
        Ok(Self { occupied, ..self })
    }

    fn retain(self, bytes: usize) -> Result<()> {
        self.reserve(bytes)?;
        self.retained.set(self.retained.get() + bytes);
        Ok(())
    }

    #[expect(
        clippy::expect_used,
        reason = "only XPath storage reserved before is released, which the count holds"
    )]
    fn release(self, bytes: usize) {
        self.retained.set(
            self.retained
                .get()
                .checked_sub(bytes)
                .expect("released XPath storage was reserved"),
        );
    }

    fn remaining(self) -> usize {
        self.limit - self.occupied - self.retained.get()
    }

    #[expect(
        clippy::expect_used,
        reason = "module compilation precharged the attribute source this reads"
    )]
    fn pending_source(self, source: &str, node: roxmltree::Node<'_, '_>) -> Self {
        // Module IR precharges attribute values. Only a borrowed slice of this node's attribute
        // may reuse its own future source allocation; generated defaults receive no credit.
        let start = source.as_ptr() as usize;
        let belongs_to_attribute = node.attributes().any(|attribute| {
            let value = attribute.value();
            let base = value.as_ptr() as usize;
            start >= base
                && start - base <= value.len()
                && source.len() <= value.len() - (start - base)
        });
        if belongs_to_attribute {
            Self {
                occupied: self
                    .occupied
                    .checked_sub(source.len())
                    .expect("attribute source was precharged by module compilation"),
                ..self
            }
        } else {
            self
        }
    }

    #[expect(clippy::expect_used, reason = "formatting to a String cannot fail")]
    fn static_error(self, arguments: std::fmt::Arguments<'_>) -> Error {
        use std::fmt::Write;
        struct Length(usize);
        impl std::fmt::Write for Length {
            fn write_str(&mut self, value: &str) -> std::fmt::Result {
                self.0 = self.0.checked_add(value.len()).ok_or(std::fmt::Error)?;
                Ok(())
            }
        }
        let mut length = Length(0);
        if length.write_fmt(arguments).is_err() || length.0 > isize::MAX as usize {
            return self.overflow();
        }
        if let Err(error) = self.reserve(length.0) {
            return error;
        }
        let mut message = String::with_capacity(length.0);
        message
            .write_fmt(arguments)
            .expect("formatting to String cannot fail");
        debug_assert_eq!(message.len(), length.0);
        Error::Static(message)
    }

    fn normalize(self, source: &str) -> Result<(Cow<'_, str>, Self)> {
        let mut length = Some(0usize);
        let changed = visit_normalized_xpath(source, |part| {
            length = length.and_then(|length| length.checked_add(part.len()));
        });
        if !changed {
            return Ok((Cow::Borrowed(source), self));
        }
        let length = length
            .filter(|length| isize::try_from(*length).is_ok())
            .ok_or_else(|| self.overflow())?;
        let workspace = self.reserve(length)?;
        let mut normalized = String::with_capacity(length);
        visit_normalized_xpath(source, |part| normalized.push_str(part));
        Ok((Cow::Owned(normalized), workspace))
    }

    fn parse_xpath(
        self,
        normalized: &str,
        source: &str,
        pattern: bool,
    ) -> Result<sxd_xpath_no_unsafe::XPath> {
        sxd_xpath_no_unsafe::Factory::build_bounded(normalized, self.remaining())
            .map_err(|error| self.parser_error(&error, source, pattern))
    }

    fn parser_error(
        self,
        error: &sxd_xpath_no_unsafe::ParserError,
        source: &str,
        pattern: bool,
    ) -> Error {
        if let Some((_, actual)) = error.allocation_limit() {
            return Error::Budget {
                kind: BudgetKind::OwnedBytes,
                limit: self.limit,
                actual: self
                    .occupied
                    .saturating_add(self.retained.get())
                    .saturating_add(actual),
            };
        }
        let kind = if pattern {
            "match pattern"
        } else {
            "XPath expression"
        };
        match self.reserve(error.owned_bytes()) {
            Ok(workspace) => {
                workspace.static_error(format_args!("invalid {kind} `{source}`: {error}"))
            }
            Err(error) => error,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ResolveRequest {
    href: String,
    base_uri: Option<String>,
    purpose: ResolvePurpose,
}

enum ResolvedModule<'input> {
    Local {
        fragment: &'input str,
    },
    External {
        resource: Arc<ResolvedResource>,
        fragment: Option<&'input str>,
    },
}

struct ResolvedIdentity {
    resource: Arc<ResolvedResource>,
    document_id: StylesheetDocumentId,
}

fn hash_entry_storage<K, V>() -> usize {
    // Hash tables retain control bytes and spare buckets. Two entry widths conservatively model
    // the standard maximum load without depending on the allocator implementation.
    std::mem::size_of::<(K, V)>().saturating_mul(2)
}

fn resolve_request_retained_bytes(href: &str, base_uri: Option<&str>) -> usize {
    hash_entry_storage::<ResolveRequest, Arc<ResolvedResource>>()
        .saturating_add(href.len())
        .saturating_add(base_uri.map_or(0, str::len))
}

fn resolved_resource_owned_bytes(resource: &ResolvedResource) -> usize {
    std::mem::size_of::<ResolvedResource>()
        .saturating_add(std::mem::size_of::<usize>().saturating_mul(2))
        .saturating_add(resource.canonical_uri.capacity())
        .saturating_add(resource.identity.0.capacity())
        .saturating_add(resource.bytes.capacity())
        .saturating_add(resource.media_type.as_ref().map_or(0, String::capacity))
        .saturating_add(resource.encoding.as_ref().map_or(0, String::capacity))
}

fn new_resolved_identity_retained_bytes(resource: &ResolvedResource) -> usize {
    resolved_resource_owned_bytes(resource)
        .saturating_add(
            hash_entry_storage::<ResourceIdentity, ResolvedIdentity>()
                .saturating_add(resource.identity.0.len()),
        )
        .saturating_add(
            std::mem::size_of::<ResourceIdentity>()
                .saturating_mul(2)
                .saturating_add(resource.identity.0.len()),
        )
        .saturating_add(std::mem::size_of::<Arc<ResolvedResource>>().saturating_mul(2))
}

fn module_document_cache_entry_bytes() -> usize {
    hash_entry_storage::<StylesheetDocumentId, ModuleDocument>()
}

fn module_source_cache_entry_bytes(identity: &ResourceIdentity) -> usize {
    hash_entry_storage::<ResourceIdentity, Arc<String>>()
        .saturating_add(identity.0.len())
        .saturating_add(std::mem::size_of::<String>())
        .saturating_add(std::mem::size_of::<usize>().saturating_mul(2))
}

#[derive(Debug, Clone)]
struct CompileContext<'a> {
    forward: bool,
    depth: usize,
    max_depth: usize,
    workspace: CompileWorkspace<'a>,
    inside_function: bool,
    /// The module document's base URI and its `xml:base` declarations,
    /// already resolved: the only copy of each URI the compile holds.
    static_bases: Rc<StaticBases>,
    stylesheet_document: StylesheetDocumentId,
    namespace_snapshot: NamespaceSnapshot,
    base_uri_snapshot: BaseUriSnapshot,
    local_bindings: Rc<RefCell<LocalBindingIndex<'a>>>,
    prefix_lists: UnboundPrefixLists,
}

type NamespaceSnapshot = Rc<RefCell<Option<(roxmltree::NodeId, Weak<NamespaceBindings>)>>>;
type BaseUriSnapshot = Rc<RefCell<Option<(roxmltree::NodeId, Option<Arc<str>>)>>>;
#[derive(Debug)]
struct LocalBindingIndex<'a> {
    entries: HashMap<roxmltree::NodeId, HashSet<ExpandedName>>,
    workspace: CompileWorkspace<'a>,
    retained_owned_bytes: usize,
}

impl LocalBindingIndex<'_> {
    fn new(workspace: CompileWorkspace<'_>) -> LocalBindingIndex<'_> {
        LocalBindingIndex {
            entries: HashMap::new(),
            workspace,
            retained_owned_bytes: 0,
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "the map's old capacity was charged when it grew"
    )]
    fn reserve_outer_slot(&mut self) -> Result<()> {
        if self.entries.len() < self.entries.capacity() {
            return Ok(());
        }
        let old_capacity = self.entries.capacity();
        let target_capacity = old_capacity.saturating_add(old_capacity.max(4));
        let requested = target_capacity
            .saturating_mul(hash_entry_storage::<roxmltree::NodeId, HashSet<ExpandedName>>());
        self.workspace.retain(requested)?;
        let mut replacement = HashMap::new();
        if let Err(error) = replacement.try_reserve(target_capacity) {
            self.workspace.release(requested);
            return Err(Error::Static(format!(
                "failed to reserve local-binding index storage: {error}"
            )));
        }
        let actual = replacement
            .capacity()
            .saturating_mul(hash_entry_storage::<roxmltree::NodeId, HashSet<ExpandedName>>());
        reconcile_compile_reservation(self.workspace, requested, actual)?;
        replacement.extend(self.entries.drain());
        std::mem::swap(&mut self.entries, &mut replacement);
        let old = replacement
            .capacity()
            .saturating_mul(hash_entry_storage::<roxmltree::NodeId, HashSet<ExpandedName>>());
        self.retained_owned_bytes = self
            .retained_owned_bytes
            .checked_sub(old)
            .expect("local-binding map capacity was previously charged")
            .saturating_add(actual);
        self.workspace.release(old);
        Ok(())
    }

    #[expect(
        clippy::expect_used,
        reason = "the parent's entry is inserted just before it is looked up"
    )]
    fn insert(&mut self, parent: roxmltree::NodeId, name: &ExpandedName) -> Result<()> {
        if !self.entries.contains_key(&parent) {
            self.reserve_outer_slot()?;
            self.entries.insert(parent, HashSet::new());
        }
        let names = self
            .entries
            .get_mut(&parent)
            .expect("local-binding parent was inserted");
        if names.contains(name) {
            return Ok(());
        }
        reserve_compile_hash_set_slot(names, self.workspace, &mut self.retained_owned_bytes)?;
        let requested = name
            .namespace
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(name.local.len());
        self.workspace.retain(requested)?;
        let retained_name = name.clone();
        let actual = retained_name
            .namespace
            .as_ref()
            .map_or(0, String::capacity)
            .saturating_add(retained_name.local.capacity());
        reconcile_compile_reservation(self.workspace, requested, actual)?;
        self.retained_owned_bytes = self.retained_owned_bytes.saturating_add(actual);
        names.insert(retained_name);
        Ok(())
    }
}

impl Drop for LocalBindingIndex<'_> {
    fn drop(&mut self) {
        self.workspace.release(self.retained_owned_bytes);
    }
}

fn reconcile_compile_reservation(
    workspace: CompileWorkspace<'_>,
    requested: usize,
    actual: usize,
) -> Result<()> {
    if actual > requested {
        if let Err(error) = workspace.retain(actual - requested) {
            workspace.release(requested);
            return Err(error);
        }
    } else {
        workspace.release(requested - actual);
    }
    Ok(())
}

#[expect(
    clippy::expect_used,
    reason = "the set's old capacity was charged when it grew"
)]
fn reserve_compile_hash_set_slot(
    names: &mut HashSet<ExpandedName>,
    workspace: CompileWorkspace<'_>,
    retained_owned_bytes: &mut usize,
) -> Result<()> {
    if names.len() < names.capacity() {
        return Ok(());
    }
    let old_capacity = names.capacity();
    let target_capacity = old_capacity.saturating_add(old_capacity.max(4));
    let requested = target_capacity.saturating_mul(hash_entry_storage::<ExpandedName, ()>());
    workspace.retain(requested)?;
    let mut replacement = HashSet::new();
    if let Err(error) = replacement.try_reserve(target_capacity) {
        workspace.release(requested);
        return Err(Error::Static(format!(
            "failed to reserve local-binding set storage: {error}"
        )));
    }
    let actual = replacement
        .capacity()
        .saturating_mul(hash_entry_storage::<ExpandedName, ()>());
    reconcile_compile_reservation(workspace, requested, actual)?;
    replacement.extend(names.drain());
    std::mem::swap(names, &mut replacement);
    let old = replacement
        .capacity()
        .saturating_mul(hash_entry_storage::<ExpandedName, ()>());
    *retained_owned_bytes = retained_owned_bytes
        .checked_sub(old)
        .expect("local-binding set capacity was previously charged")
        .saturating_add(actual);
    workspace.release(old);
    Ok(())
}

impl<'a> CompileContext<'a> {
    fn new(
        forward: bool,
        depth: usize,
        max_depth: usize,
        static_bases: Rc<StaticBases>,
        stylesheet_document: StylesheetDocumentId,
        workspace: CompileWorkspace<'a>,
        prefix_lists: UnboundPrefixLists,
    ) -> Result<Self> {
        ensure(BudgetKind::RecursionDepth, max_depth, depth)?;
        Ok(Self {
            prefix_lists,
            forward,
            depth,
            max_depth,
            workspace,
            inside_function: false,
            static_bases,
            stylesheet_document,
            namespace_snapshot: Rc::new(RefCell::new(None)),
            base_uri_snapshot: Rc::new(RefCell::new(None)),
            local_bindings: Rc::new(RefCell::new(LocalBindingIndex::new(workspace))),
        })
    }

    fn descend(&self) -> Result<Self> {
        let depth = self.depth.saturating_add(1);
        ensure(BudgetKind::RecursionDepth, self.max_depth, depth)?;
        let mut descended = self.clone();
        descended.depth = depth;
        Ok(descended)
    }

    fn inside_function(mut self) -> Self {
        self.inside_function = true;
        self
    }

    /// The static base URI of `node` (XSLT 1.0 section 12.1), shared with every
    /// other instruction under the same declaration.
    fn static_base(&self, node: roxmltree::Node<'_, '_>) -> StaticBase {
        self.static_bases.of(node)
    }

    /// The context a pattern of `node` evaluates its predicates in: the
    /// node's static base and its stylesheet document.
    fn pattern_context(
        &self,
        node: roxmltree::Node<'_, '_>,
    ) -> (Option<Arc<str>>, StylesheetDocumentId) {
        (self.static_base(node).uri, self.stylesheet_document)
    }

    fn expression(&self, source: &str, node: roxmltree::Node<'_, '_>) -> Result<Expression> {
        let mut snapshot = self.namespace_snapshot.borrow_mut();
        let cached = snapshot
            .as_ref()
            .filter(|(id, _)| *id == node.id())
            .and_then(|(_, namespaces)| namespaces.upgrade());
        let namespaces = if let Some(namespaces) = cached {
            namespaces
        } else {
            self.workspace
                .retain(namespace_copy_bytes(node, true, self.workspace)?)?;
            let namespaces = Arc::new(NamespaceBindings::new(namespaces(node)));
            *snapshot = Some((node.id(), Arc::downgrade(&namespaces)));
            namespaces
        };
        let mut base_snapshot = self.base_uri_snapshot.borrow_mut();
        let static_base_uri = if let Some((id, base_uri)) = base_snapshot.as_ref()
            && *id == node.id()
        {
            base_uri.clone()
        } else {
            let base_uri = self.static_base(node).uri;
            *base_snapshot = Some((node.id(), base_uri.clone()));
            base_uri
        };
        Expression::new_with_namespaces_and_base(
            source,
            namespaces,
            static_base_uri,
            self.stylesheet_document,
            self.max_depth,
            self.workspace,
            self.workspace.pending_source(source, node),
        )
    }

    fn has_visible_local_binding(
        &self,
        node: roxmltree::Node<'_, '_>,
        name: &ExpandedName,
    ) -> bool {
        let bindings = self.local_bindings.borrow();
        let mut cursor = node;
        while let Some(parent) = cursor.parent_element() {
            if bindings
                .entries
                .get(&parent.id())
                .is_some_and(|names| names.contains(name))
            {
                return true;
            }
            cursor = parent;
        }
        false
    }

    fn register_local_binding(
        &self,
        node: roxmltree::Node<'_, '_>,
        name: &ExpandedName,
    ) -> Result<()> {
        let Some(parent) = node.parent_element() else {
            return Ok(());
        };
        self.local_bindings.borrow_mut().insert(parent.id(), name)
    }

    fn with_literal_version(mut self, node: roxmltree::Node<'_, '_>) -> Result<Self> {
        if let Some(version) = node.attribute((XSLT_NS, "version")) {
            self.forward = stylesheet_version_is_forward_compatible(version)?;
        }
        Ok(self)
    }
}

fn resource_source(resource: &ResolvedResource, state: &mut CompileState) -> Result<Arc<String>> {
    if let Some(source) = state.module_sources.get(&resource.identity) {
        return Ok(Arc::clone(source));
    }
    let cache_entry_bytes = module_source_cache_entry_bytes(&resource.identity);
    state.charge_owned(cache_entry_bytes)?;
    let remaining_stylesheet = state
        .budget
        .stylesheet_bytes
        .saturating_sub(state.stylesheet_bytes);
    let remaining_owned = state.remaining_owned_bytes();
    // Every use of the source parses it, and a parse charges at least the
    // text's length to the parse work (and the work ceiling it shares): text
    // past what is left of either is refused before it is decoded.
    let remaining_parse = state.parse_work.remaining();
    let maximum = remaining_stylesheet.min(remaining_owned);
    let decoded = match decode_resource(
        &resource.bytes,
        resource.encoding.as_deref(),
        true,
        maximum.min(remaining_parse),
    ) {
        Ok(decoded) => decoded,
        Err(error) => {
            state.release_owned(cache_entry_bytes);
            return Err(match error {
                // The charge is past what is left, so it refuses as the parse
                // of the text would, naming the limit that binds.
                xml_sec_xml_input::Error::DecodedLimit { actual, .. }
                    if remaining_parse < maximum =>
                {
                    match state.parse_work.charge(actual) {
                        Err(refused) => refused,
                        Ok(()) => Error::Budget {
                            kind: BudgetKind::ParseWorkBytes,
                            limit: state.budget.parse_work_bytes,
                            actual,
                        },
                    }
                }
                xml_sec_xml_input::Error::DecodedLimit { actual, .. }
                    if remaining_stylesheet <= remaining_owned =>
                {
                    Error::Budget {
                        kind: BudgetKind::StylesheetBytes,
                        limit: state.budget.stylesheet_bytes,
                        actual: state.stylesheet_bytes.saturating_add(actual),
                    }
                }
                xml_sec_xml_input::Error::DecodedLimit { actual, .. } => Error::Budget {
                    kind: BudgetKind::OwnedBytes,
                    limit: state.budget.owned_bytes,
                    actual: state
                        .owned_bytes
                        .saturating_add(state.xpath_owned_bytes.get())
                        .saturating_add(actual),
                },
                error => Error::Xml(error.to_string()),
            });
        }
    };
    state.charge_stylesheet(decoded.len())?;
    state.charge_owned(decoded.capacity())?;
    let source = Arc::new(decoded);
    state
        .module_sources
        .insert(resource.identity.clone(), Arc::clone(&source));
    Ok(source)
}

/// The semantic document of `xml`, whose base URI `base_uri` already resolved
/// `base_components` `xml:base` values.
fn parse_semantic_document_metered(
    xml: &str,
    (base_uri, base_components): (Option<&str>, usize),
    state: &mut CompileState,
) -> Result<Document> {
    let (projected_bytes, (unresolved, unresolved_bytes)) =
        with_frontend_document(xml, state, |parsed, state| {
            let projected = xml
                .len()
                .saturating_add(estimate_compiled_owned_bytes(parsed))
                .saturating_add(
                    base_uri
                        .map_or(0, str::len)
                        .saturating_mul(parsed.descendants().count()),
                );
            Ok((projected, computed_xml_base_places(parsed, state)?))
        })?;
    let release_unresolved = |state: &mut CompileState| state.release_owned(unresolved_bytes);
    if let Err(error) = state.charge_owned(projected_bytes) {
        release_unresolved(state);
        return Err(error);
    }
    let parser_workspace = parser_workspace_bytes(xml);
    if let Err(error) = state.charge_owned(parser_workspace) {
        release_unresolved(state);
        return Err(error);
    }
    // The tree may grow past its projection into what the compile has left,
    // as the copy of an inherited base URI each node keeps can. All three were
    // admitted by the compile's limit, so their sum fits it.
    let limit = projected_bytes + parser_workspace + state.remaining_owned_bytes();
    // A computed xml:base gives the result element its base when it runs:
    // the stylesheet's document keeps it as written, as its static bases do.
    let document = Document::parse_iterative_bounded_except(
        xml,
        (base_uri, base_components),
        ParseBudget::UNBOUNDED.with_owned_bytes(limit),
        &mut state.parse_work,
        &unresolved,
    );
    drop(unresolved);
    release_unresolved(state);
    state.release_owned(parser_workspace);
    // What the tree holds past its projection is the compile's to hold; a
    // tree past the limit is refused as the compile's own charge refuses it.
    match document {
        Ok(document) => {
            if let Some(excess) = document.retained_bytes().checked_sub(projected_bytes) {
                state.charge_owned(excess)?;
            }
            Ok(document)
        }
        Err(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            actual,
            limit: refused,
        }) => {
            // A refusal past the projection is charged as the compile's own;
            // one that reports less (a buffer the parser could not grow
            // reports the capacity it asked for) is the parser's error as is.
            if let Some(excess) = actual.checked_sub(projected_bytes) {
                state.charge_owned(excess)?;
            }
            // The charge fit, so the refusal was the parser's own storage.
            Err(Error::Budget {
                kind: BudgetKind::OwnedBytes,
                limit: refused,
                actual,
            })
        }
        Err(error) => Err(error),
    }
}

enum StylesheetModuleKind {
    Standard { forward: bool },
    Simplified,
}

fn stylesheet_module_kind(root: roxmltree::Node<'_, '_>) -> Result<StylesheetModuleKind> {
    if root.tag_name().namespace() == Some(XSLT_NS) {
        if matches!(root.tag_name().name(), "stylesheet" | "transform") {
            return Ok(StylesheetModuleKind::Standard {
                forward: module_forward_compatible(root)?,
            });
        }
        // XSLT 1.0 section 2.3 permits only a literal result element as a simplified
        // stylesheet; XSLT-namespace elements are instructions, not literal results.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#result-element-stylesheet
        return Err(Error::Static(format!(
            "xsl:{} cannot be the document element of a stylesheet",
            root.tag_name().name()
        )));
    }
    root.attribute((XSLT_NS, "version"))
        .ok_or_else(|| Error::Static("literal result stylesheet requires xsl:version".into()))
        .and_then(parse_stylesheet_version)?;
    Ok(StylesheetModuleKind::Simplified)
}

fn stylesheet_module_root<'nodes, 'input>(
    document: &'nodes roxmltree::Document<'input>,
    fragment: Option<&str>,
    semantic_document: Option<&Document>,
) -> Result<roxmltree::Node<'nodes, 'input>> {
    let Some(raw_fragment) = fragment else {
        return Ok(document.root_element());
    };
    // XSLT 1.0 sections 2.6 and 2.7 allow a URI reference to identify an embedded
    // xsl:stylesheet by its ID. Module selection is per reference, not per fetched resource.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#embedded
    let fragment = ValidatedXPointerFragment::new(raw_fragment)?;
    let semantic_ordinal = semantic_document
        .map(|semantic| {
            semantic
                .ids()
                .find_map(|(value, _root, owner)| {
                    fragment
                        .equals(value)
                        .then(|| semantic_element_ordinal(semantic, owner))
                })
                .transpose()
        })
        .transpose()?
        .flatten();
    // XML 1.0 section 3.3.1 assigns ID semantics from the declared type, not from an
    // attribute name. XPointer Framework section 3.2 resolves shorthand pointers through that
    // typed ID index. The unqualified `id` scan below is retained only as a compatibility
    // extension for historical stylesheets. https://www.w3.org/TR/xml/#id
    // https://www.w3.org/TR/2003/REC-xptr-framework-20030325/#shorthand
    let mut selected = None;
    let mut semantic_match_found = semantic_ordinal.is_none();
    for (ordinal, node) in document
        .descendants()
        .filter(roxmltree::Node::is_element)
        .enumerate()
    {
        let typed_match = semantic_ordinal == Some(ordinal);
        semantic_match_found |= typed_match;
        let unqualified_match = node
            .attribute("id")
            .is_some_and(|candidate| fragment.equals(candidate));
        if !typed_match && !unqualified_match {
            continue;
        }
        if selected.replace(node).is_some() {
            return Err(Error::Static(format!(
                "stylesheet module fragment #{raw_fragment} is not unique"
            )));
        }
    }
    if !semantic_match_found {
        return Err(Error::Xml(
            "semantic and frontend XML element order diverged".into(),
        ));
    }
    let selected = selected.ok_or_else(|| {
        Error::Static(format!(
            "stylesheet module fragment #{raw_fragment} does not identify an element"
        ))
    })?;
    if selected.tag_name().namespace() != Some(XSLT_NS)
        || !matches!(selected.tag_name().name(), "stylesheet" | "transform")
    {
        return Err(Error::Static(format!(
            "stylesheet module fragment #{raw_fragment} does not identify xsl:stylesheet"
        )));
    }
    Ok(selected)
}

fn semantic_element_ordinal(document: &Document, owner: super::NodeId) -> Result<usize> {
    document
        .nodes()
        .filter(|(_, node)| matches!(node.kind, NodeKind::Element { .. }))
        .position(|(id, _)| id == owner)
        .ok_or_else(|| Error::Xml("stylesheet ID owner is not an element".into()))
}

fn module_forward_compatible(root: roxmltree::Node<'_, '_>) -> Result<bool> {
    match root.attribute("version") {
        Some(version) => stylesheet_version_is_forward_compatible(version),
        None => Err(Error::Static("xsl:stylesheet requires version".into())),
    }
}

fn stylesheet_version_is_forward_compatible(version: &str) -> Result<bool> {
    // XSLT 1.0 sections 2.2 and 2.5 enable forwards-compatible processing whenever
    // the version Number is not equal to 1.0, including values below 1.0.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#forwards
    Ok(!super::number::equal(
        parse_stylesheet_version(version)?,
        1.0,
    ))
}

fn parse_stylesheet_version(version: &str) -> Result<f64> {
    // XSLT 1.0 sections 2.2 and 2.3 define version as XPath's Number production;
    // host float syntax is wider: https://www.w3.org/TR/1999/REC-xpath-19991116/#exprlex
    super::xpath::parse_xpath_number_token(version)
        .filter(|value| value.is_finite())
        .ok_or_else(|| Error::Static(format!("unsupported XSLT version {version}")))
}

/// The effective base URI of each element of one module document that declares
/// `xml:base`, with the `xml:base` values it resolved, its own included.
///
/// Built once when the document is opened for compilation, before any of its
/// modules is requested, within the compile's XML Base limits; instructions and
/// module references then read their static base from it rather than resolving
/// the ancestor chain again for each one (XML Base section 4.2).
#[derive(Debug, Default)]
struct StaticBases {
    entries: HashMap<roxmltree::NodeId, (Arc<str>, usize)>,
    /// The module's own base URI, shared by every instruction without a declaration.
    module_base: Option<Arc<str>>,
    /// The `xml:base` values the module's own base URI was resolved from.
    module_components: usize,
    /// The table's own storage, released when the document's compilation ends;
    /// a URI stays charged then only when a compiled instruction kept it.
    owned_bytes: usize,
}

impl StaticBases {
    fn resolve(
        document: &roxmltree::Document<'_>,
        module_base: Option<&str>,
        state: &mut CompileState,
    ) -> Result<Self> {
        let declaring = document
            .descendants()
            .filter(|node| node.is_element() && node.attribute((XML_NS, "base")).is_some())
            .count();
        state.charge_owned(module_base.map_or(0, str::len))?;
        // The document's own declarations continue the values its base resolved.
        let mut bases = Self {
            module_base: module_base.map(Arc::from),
            module_components: state.document_base_components(),
            ..Self::default()
        };
        if declaring == 0 {
            return Ok(bases);
        }
        let table = declaring * hash_entry_storage::<roxmltree::NodeId, (Arc<str>, usize)>();
        state.charge_owned(table)?;
        bases.owned_bytes = table;
        bases.entries.try_reserve(declaring).map_err(|error| {
            Error::Static(format!("failed to reserve xml:base storage: {error}"))
        })?;
        // Depth first, each element's nearest declared base carried down to its
        // children, so no declaration searches its ancestors again. The open
        // frames are held in the workspace while the walk runs.
        let mut frames = Vec::new();
        let mut frames_owned = 0;
        let walked = bases.walk(document, module_base, &mut frames, &mut frames_owned, state);
        drop(frames);
        state.release_owned(frames_owned);
        walked?;
        Ok(bases)
    }

    /// Resolves every `xml:base` of `document` in document order, keeping
    /// the open elements' inherited bases in `frames`, whose storage
    /// `frames_owned` counts.
    fn walk<'a, 'input>(
        &mut self,
        document: &'a roxmltree::Document<'input>,
        module_base: Option<&str>,
        frames: &mut Vec<StaticBaseFrame<'a, 'input>>,
        frames_owned: &mut usize,
        state: &mut CompileState,
    ) -> Result<()> {
        push_frame(
            frames,
            (document.root().children(), None, LiteralScope::default()),
            frames_owned,
            state,
        )?;
        while let Some((children, inherited, scope)) = frames.last_mut() {
            let Some(element) = children.next() else {
                frames.pop();
                continue;
            };
            if !element.is_element() {
                continue;
            }
            let inherited = inherited.clone();
            let scope = scope.of(element, state)?;
            let declared = element.attribute((XML_NS, "base"));
            let computed = match declared {
                Some(reference) => computed_literal_xml_base(element, reference, scope, state)?,
                None => false,
            };
            let own = match declared {
                // A literal result element's xml:base whose value is computed
                // gives the result element its base when it is evaluated; the
                // stylesheet element keeps the base it inherits.
                Some(_) if computed => inherited,
                Some(reference) => Some(self.resolve_declaration(
                    element.id(),
                    reference,
                    inherited.as_ref(),
                    module_base,
                    state,
                )?),
                None => inherited,
            };
            push_frame(
                frames,
                (element.children(), own, scope),
                frames_owned,
                state,
            )?;
        }
        Ok(())
    }

    /// Resolves the `xml:base` `reference` of `element` against the base it
    /// inherits, records it, and returns it for the element's children.
    fn resolve_declaration(
        &mut self,
        element: roxmltree::NodeId,
        reference: &str,
        inherited: Option<&(Arc<str>, usize)>,
        module_base: Option<&str>,
        state: &mut CompileState,
    ) -> Result<(Arc<str>, usize)> {
        let (base, inherited_components) = match inherited {
            Some((base, components)) => (Some(&**base), *components),
            None => (module_base, self.module_components),
        };
        let components = ParseWork::refined_xml_base_components(
            inherited_components,
            state.budget.xml_base.components,
        )?;
        // Admitted before the URI is built, then settled to its length.
        let bound = super::resolver::resolved_uri_bound(base, reference)
            .ok_or_else(|| state.workspace().overflow())?;
        state.charge_owned(bound)?;
        let resolved = state
            .parse_work
            .resolve_xml_base(base, reference, components)
            .and_then(|resolved| match resolved.len().checked_sub(bound) {
                None => {
                    state.release_owned(bound - resolved.len());
                    Ok(resolved)
                }
                Some(excess) => state.charge_owned(excess).map(|()| resolved),
            });
        let resolved = match resolved {
            Ok(resolved) => resolved,
            Err(error) => {
                state.release_owned(bound);
                return Err(error);
            }
        };
        // The shared copy is made while the resolved string still holds the
        // URI: both are charged for that moment, then the string's charge
        // goes with it and the copy keeps the URI's.
        if let Err(error) = state.charge_owned(resolved.len()) {
            state.release_owned(resolved.len());
            return Err(error);
        }
        let copied = resolved.len();
        let entry = (Arc::<str>::from(resolved), components);
        state.release_owned(copied);
        self.entries
            .insert(element, (Arc::clone(&entry.0), components));
        Ok(entry)
    }

    /// The entry of `node` or of its nearest ancestor that has one.
    fn nearest(&self, node: roxmltree::Node<'_, '_>) -> Option<&(Arc<str>, usize)> {
        if self.entries.is_empty() {
            return None;
        }
        node.ancestors()
            .filter(roxmltree::Node::is_element)
            .find_map(|ancestor| self.entries.get(&ancestor.id()))
    }

    /// The static base URI of `node` (XSLT 1.0 section 12.1): the one its own
    /// or inherited `xml:base` gives it, or its module's, with the values it
    /// was resolved from.
    fn of(&self, node: roxmltree::Node<'_, '_>) -> StaticBase {
        match self.nearest(node) {
            Some((uri, components)) => StaticBase {
                uri: Some(Arc::clone(uri)),
                components: *components,
            },
            None => StaticBase {
                uri: self.module_base.clone(),
                components: self.module_components,
            },
        }
    }
}

/// An open element of the static-base walk: its children still to visit, the
/// nearest base they inherit and the element's [`LiteralScope`].
type StaticBaseFrame<'a, 'input> = (
    roxmltree::Children<'a, 'input>,
    Option<(Arc<str>, usize)>,
    LiteralScope,
);

/// What an element's ancestors decide of whether it can be a literal result
/// element, carried down the static-base walk so no element searches its
/// ancestors for it.
#[derive(Debug, Clone, Copy, Default)]
struct LiteralScope {
    /// The element is, or is inside, a top-level element outside the XSLT
    /// namespace other than an EXSLT function declaration, which is ignored
    /// with its content (XSLT 1.0 section 2.2).
    metadata: bool,
    /// The element or an ancestor declares extension element prefixes, so it
    /// may be an extension element (section 14.1).
    extensions: bool,
}

impl LiteralScope {
    /// The scope of `element`, a child of the element this scope is of.
    fn of(self, element: roxmltree::Node<'_, '_>, state: &mut CompileState) -> Result<Self> {
        let foreign = element.tag_name().namespace() != Some(XSLT_NS);
        // A stylesheet element starts a module: one a local reference selects
        // inside a foreign top-level wrapper is stylesheet code, not the
        // wrapper's ignored content, and keeps the XML Base it inherits.
        if element.has_tag_name((XSLT_NS, "stylesheet"))
            || element.has_tag_name((XSLT_NS, "transform"))
        {
            return Ok(Self {
                metadata: false,
                extensions: self.extensions
                    || element.attribute("extension-element-prefixes").is_some(),
            });
        }
        let top_level = element.parent_element().is_some_and(|parent| {
            parent.has_tag_name((XSLT_NS, "stylesheet"))
                || parent.has_tag_name((XSLT_NS, "transform"))
        });
        // As `is_extension_element` reads a declaration.
        let declares = element
            .attribute((XSLT_NS, "extension-element-prefixes"))
            .is_some()
            || (!foreign && element.attribute("extension-element-prefixes").is_some());
        // A function declaration is the one top-level element outside the
        // XSLT namespace that the compiler runs rather than ignores, as
        // `compile_top_level` reads it.
        let ignored = !self.metadata
            && foreign
            && top_level
            && !(element.has_tag_name((EXSLT_FUNCTIONS_NS, "function"))
                && extension_element_in_walk(element, state)?);
        Ok(Self {
            metadata: self.metadata || ignored,
            extensions: self.extensions || declares,
        })
    }
}

/// Whether `element` is an extension element (XSLT 1.0 section 14.1) as the
/// compiler reads it under its handling of unbound prefixes, for an
/// `xml:base` walk. The ancestors it searches and the prefix lists it reads
/// are charged to the parse work. A list the compiler rejects declares
/// nothing here: compiling the element reports it, and a forwards-compatible
/// stylesheet ignores it as a whole (section 2.5).
fn extension_element_in_walk(
    element: roxmltree::Node<'_, '_>,
    state: &mut CompileState,
) -> Result<bool> {
    // `is_extension_element` reads each declaring ancestor's list and, for
    // each, searches from that ancestor up to the nearest version: one step
    // per ancestor, plus one per declaration still searching at it, all
    // counted in a single pass up before any is taken.
    let mut read = 0usize;
    let mut searching = 0usize;
    for ancestor in element.ancestors().filter(roxmltree::Node::is_element) {
        // The declaration `is_extension_element` reads: the qualified
        // attribute anywhere, the unqualified one on an XSLT element only.
        if let Some(list) = ancestor
            .attribute((XSLT_NS, "extension-element-prefixes"))
            .or_else(|| {
                (ancestor.tag_name().namespace() == Some(XSLT_NS))
                    .then(|| ancestor.attribute("extension-element-prefixes"))
                    .flatten()
            })
        {
            read = read.saturating_add(list.len());
            searching += 1;
        }
        read = read.saturating_add(1).saturating_add(searching);
        let version = if ancestor.has_tag_name((XSLT_NS, "stylesheet"))
            || ancestor.has_tag_name((XSLT_NS, "transform"))
        {
            ancestor.attribute("version")
        } else {
            ancestor.attribute((XSLT_NS, "version"))
        };
        // Each search that reaches a version parses its text.
        if let Some(version) = version {
            read = read.saturating_add(searching.saturating_mul(version.len()));
            searching = 0;
        }
    }
    state.parse_work.charge(read)?;
    Ok(is_extension_element(element, state.prefix_lists).unwrap_or(false))
}

/// Pushes `frame`, charging the walk's storage as it grows.
fn push_frame<'a, 'input>(
    frames: &mut Vec<StaticBaseFrame<'a, 'input>>,
    frame: StaticBaseFrame<'a, 'input>,
    frames_owned: &mut usize,
    state: &mut CompileState,
) -> Result<()> {
    if frames.len() == frames.capacity() {
        let additional = frames.capacity().max(4);
        let bytes = additional * std::mem::size_of::<StaticBaseFrame<'a, 'input>>();
        state.charge_owned(bytes)?;
        *frames_owned += bytes;
        frames.try_reserve_exact(additional).map_err(|error| {
            Error::Static(format!("failed to reserve xml:base walk storage: {error}"))
        })?;
    }
    frames.push(frame);
    Ok(())
}

/// Whether `element`'s xml:base `reference` is an attribute value template of
/// a literal result element whose value differs from its text: an element
/// outside the XSLT namespace that is neither a top-level element nor inside
/// one outside the XSLT namespace, which is ignored with its content (XSLT 1.0
/// sections 2.2 and 7.1.1), nor an extension element (section 14.1), whose
/// text holds a brace (section 7.6.2), whether opening an expression or
/// doubled as a literal one. Extension lists are read as the compiler reads
/// them ([`extension_element_in_walk`]). `scope` is what the element's
/// ancestors decide: only an element under an extension declaration searches
/// its ancestors, as its compilation does.
fn computed_literal_xml_base(
    element: roxmltree::Node<'_, '_>,
    reference: &str,
    scope: LiteralScope,
    state: &mut CompileState,
) -> Result<bool> {
    if element.tag_name().namespace() == Some(XSLT_NS)
        || scope.metadata
        || !reference.contains(['{', '}'])
    {
        return Ok(false);
    }
    // A simplified stylesheet's root compiles as a literal result element
    // whatever extension prefixes it declares (XSLT 1.0 section 2.3), as
    // `compile_module_root` dispatches it.
    if element.parent_element().is_none() && element.attribute((XSLT_NS, "version")).is_some() {
        return Ok(true);
    }
    Ok(!(scope.extensions && extension_element_in_walk(element, state)?))
}

/// The places, in document order among the elements of `document`, of those
/// whose `xml:base` is computed ([`computed_literal_xml_base`]), with the
/// workspace they and the walk's open elements were charged in `state`,
/// which the places keep until the caller releases it.
fn computed_xml_base_places(
    document: &roxmltree::Document<'_>,
    state: &mut CompileState,
) -> Result<(Vec<usize>, usize)> {
    let mut places = Vec::new();
    let mut places_owned = 0usize;
    let mut frames: Vec<(roxmltree::Children<'_, '_>, LiteralScope)> = Vec::new();
    let mut frames_owned = 0usize;
    let mut walk = || -> Result<()> {
        let mut push = |frames: &mut Vec<_>, frame, state: &mut CompileState| -> Result<()> {
            if frames.len() == frames.capacity() {
                let additional = frames.capacity().max(4);
                let bytes =
                    additional * std::mem::size_of::<(roxmltree::Children<'_, '_>, LiteralScope)>();
                state.charge_owned(bytes)?;
                frames_owned += bytes;
                frames.try_reserve_exact(additional).map_err(|error| {
                    Error::Static(format!("failed to reserve xml:base walk storage: {error}"))
                })?;
            }
            frames.push(frame);
            Ok(())
        };
        push(
            &mut frames,
            (document.root().children(), LiteralScope::default()),
            state,
        )?;
        let mut place = 0usize;
        while let Some((children, scope)) = frames.last_mut() {
            let Some(element) = children.next() else {
                frames.pop();
                continue;
            };
            if !element.is_element() {
                continue;
            }
            let scope = scope.of(element, state)?;
            if let Some(reference) = element.attribute((XML_NS, "base"))
                && computed_literal_xml_base(element, reference, scope, state)?
            {
                if places.len() == places.capacity() {
                    let additional = places.capacity().max(4);
                    let bytes = additional * std::mem::size_of::<usize>();
                    state.charge_owned(bytes)?;
                    places_owned += bytes;
                    places.try_reserve_exact(additional).map_err(|error| {
                        Error::Static(format!("failed to reserve xml:base storage: {error}"))
                    })?;
                }
                places.push(place);
            }
            place += 1;
            push(&mut frames, (element.children(), scope), state)?;
        }
        Ok(())
    };
    let walked = walk();
    drop(frames);
    state.release_owned(frames_owned);
    if let Err(error) = walked {
        state.release_owned(places_owned);
        return Err(error);
    }
    Ok((places, places_owned))
}

/// Opens `document` for compilation under `module_base`: its static bases are
/// resolved first and are the current ones until `compile` returns.
#[expect(
    clippy::expect_used,
    reason = "this function pushed the document's static bases before compiling and pops only them"
)]
fn with_static_bases<T>(
    document: &roxmltree::Document<'_>,
    module_base: Option<&str>,
    state: &mut CompileState,
    compile: impl FnOnce(&mut CompileState) -> Result<T>,
) -> Result<T> {
    let bases = StaticBases::resolve(document, module_base, state)?;
    state.static_bases.push(Rc::new(bases));
    let result = compile(state);
    let bases = state
        .static_bases
        .pop()
        .expect("the document's static bases were pushed before compilation");
    // Every context sharing the table ends with the compilation that made it.
    let mut released = bases.owned_bytes;
    if let Ok(bases) = Rc::try_unwrap(bases) {
        // A URI no compiled instruction kept is freed with the table.
        let unkept = |uri: &Arc<str>| {
            if Arc::strong_count(uri) == 1 {
                uri.len()
            } else {
                0
            }
        };
        released += bases.module_base.as_ref().map_or(0, unkept);
        released += bases
            .entries
            .values()
            .map(|(uri, _)| unkept(uri))
            .sum::<usize>();
    }
    state.release_owned(released);
    result
}

fn compile_parameterized_sequence(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<(Vec<Variable>, InstructionSequence)> {
    let mut children = node.children().peekable();
    let mut parameters = Vec::new();
    while let Some(child) = children.peek().copied() {
        if child.has_tag_name((XSLT_NS, "param")) {
            parameters.push(compile_variable(child, context)?);
            children.next();
        } else if is_ignorable_stylesheet_child(child) {
            children.next();
        } else {
            break;
        }
    }
    Ok((parameters, compile_sequence(children, context)?))
}

fn compile_sequence<'a>(
    nodes: impl Iterator<Item = roxmltree::Node<'a, 'a>>,
    context: &CompileContext<'_>,
) -> Result<InstructionSequence> {
    Ok(compile_instructions(nodes, context)?.into())
}

fn compile_instructions<'a>(
    nodes: impl Iterator<Item = roxmltree::Node<'a, 'a>>,
    context: &CompileContext<'_>,
) -> Result<Vec<Instruction>> {
    let mut out = Vec::new();
    let mut follows_function_result = false;
    for node in nodes {
        if node.is_text() {
            if let Some(text) = node.text() {
                // XSLT strips whitespace-only stylesheet nodes unless explicitly
                // preserved by xsl:text; retaining indentation changes result trees.
                if !is_xml_whitespace_only(text) || stylesheet_space_is_preserved(node) {
                    out.push(Instruction::Text(text.to_owned(), false));
                }
            }
        } else if node.is_element() {
            if context.inside_function
                && follows_function_result
                && node.has_tag_name((XSLT_NS, "fallback"))
            {
                continue;
            }
            follows_function_result = node.has_tag_name((EXSLT_FUNCTIONS_NS, "result"));
            out.push(compile_instruction(node, context.descend()?)?);
        }
    }
    Ok(out)
}

fn stylesheet_space_is_preserved(node: roxmltree::Node<'_, '_>) -> bool {
    // XML 1.0 Fifth Edition section 2.10 permits ignoring an erroneous xml:space;
    // continue to the nearest ancestor with a meaningful value.
    // https://www.w3.org/TR/2008/REC-xml-20081126/#sec-white-space
    node.ancestors()
        .filter(roxmltree::Node::is_element)
        .filter_map(|ancestor| ancestor.attribute((XML_NS, "space")))
        .find_map(|value| match value {
            "preserve" => Some(true),
            "default" => Some(false),
            _ => None,
        })
        .unwrap_or(false)
}
fn compile_function_result(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<Instruction> {
    if !context.inside_function {
        return Err(Error::Static(
            "func:result is only permitted inside func:function".into(),
        ));
    }
    let select = node
        .attribute("select")
        .map(|value| context.expression(value, node))
        .transpose()?;
    let base_uri = context.static_base(node);
    let body = compile_sequence(node.children(), context)?;
    if select.is_some() && !body.is_empty() {
        return Err(Error::Static(
            "func:result with select cannot have content".into(),
        ));
    }
    Ok(Instruction::FunctionResult {
        select,
        content: body,
        base_uri,
    })
}

fn compile_fallback<'a>(
    node: roxmltree::Node<'a, 'a>,
    context: &CompileContext<'_>,
    validate: impl Fn(roxmltree::Node<'a, 'a>) -> Result<()>,
) -> Result<Instruction> {
    let mut fallback = Vec::new();
    let mut present = false;
    for child in node
        .children()
        .filter(|child| child.has_tag_name((XSLT_NS, "fallback")))
    {
        present = true;
        validate(child)?;
        fallback.extend(compile_instructions(child.children(), &context.descend()?)?);
    }
    Ok(Instruction::ExtensionFallback {
        name: node.tag_name().name().into(),
        present,
        body: fallback.into(),
    })
}

fn compile_extension_instruction(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<Instruction> {
    let locator = match (node.tag_name().namespace(), node.tag_name().name()) {
        (Some(XT_NS), "document") => Some("href"),
        (Some(SAXON_NS), "output") | (Some(XALAN_REDIRECT_NS), "write") => Some("file"),
        _ => None,
    };
    if let Some(locator) = locator {
        let uri = parse_avt(required_attr(node, locator)?, node, context)?;
        let properties = node
            .attributes()
            .filter(|attribute| attribute.name() != locator)
            .map(|attribute| {
                if attribute.namespace().is_some() {
                    return Err(Error::Static(format!(
                        "unsupported namespaced secondary-output attribute {}",
                        attribute.name()
                    )));
                }
                Ok((
                    attribute.name().to_owned(),
                    parse_avt(attribute.value(), node, context)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        return Ok(Instruction::SecondaryOutput {
            uri,
            properties,
            body: compile_sequence(
                node.children()
                    .filter(|child| !child.has_tag_name((XSLT_NS, "fallback"))),
                &context.descend()?,
            )?,
        });
    }
    let comment = match (node.tag_name().namespace(), node.tag_name().name()) {
        (Some(LIBXSLT_TEST_NS), "test") => Some("libxslt:test element test worked"),
        (Some(LIBXSLT_TEST_PLUGIN_NS), "testplugin") => {
            Some("libxslt:testplugin element test worked")
        }
        _ => None,
    };
    if let Some(comment) = comment {
        return Ok(Instruction::CompatibilityComment(comment.into()));
    }
    compile_fallback(node, context, |child| {
        validate_instruction_attributes(child, context.forward)
    })
}

fn compile_apply_templates(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<Instruction> {
    let mut sorts = vec![];
    let mut parameters = vec![];
    let mut names = HashSet::new();
    let mut saw_parameter = false;
    for child in node.children() {
        if is_ignorable_stylesheet_child(child) {
            continue;
        }
        if child.has_tag_name((XSLT_NS, "sort")) && !saw_parameter {
            sorts.push(compile_sort(child, context)?);
        } else if child.has_tag_name((XSLT_NS, "with-param")) {
            saw_parameter = true;
            push_with_param(&mut parameters, &mut names, child, &context.descend()?)?;
        } else {
            return Err(Error::Static(
                "xsl:apply-templates accepts only xsl:sort and xsl:with-param".into(),
            ));
        }
    }
    Ok(Instruction::ApplyTemplates {
        select: context.expression(node.attribute("select").unwrap_or("node()"), node)?,
        mode: optional_qname_attr(node, "mode")?,
        sorts,
        parameters,
    })
}

fn compile_call_template(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<Instruction> {
    let mut parameters = Vec::new();
    let mut names = HashSet::new();
    for child in node.children() {
        if is_ignorable_stylesheet_child(child) {
            continue;
        }
        if !child.has_tag_name((XSLT_NS, "with-param")) {
            return Err(Error::Static(
                "xsl:call-template accepts only xsl:with-param".into(),
            ));
        }
        push_with_param(&mut parameters, &mut names, child, &context.descend()?)?;
    }
    Ok(Instruction::CallTemplate {
        name: required_qname_attr(node, "name")?,
        parameters,
    })
}

fn compile_for_each(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<Instruction> {
    let mut sorts = vec![];
    let mut body = vec![];
    let mut sorting = true;
    for child in node.children() {
        if child.has_tag_name((XSLT_NS, "sort")) && sorting {
            sorts.push(compile_sort(child, context)?);
        } else if !is_ignorable_stylesheet_child(child) {
            sorting = false;
            if child.is_text() {
                if let Some(text) = child.text()
                    && (!is_xml_whitespace_only(text) || stylesheet_space_is_preserved(child))
                {
                    body.push(Instruction::Text(text.into(), false));
                }
            } else if child.is_element() {
                body.push(compile_instruction(child, context.descend()?)?);
            }
        }
    }
    Ok(Instruction::ForEach {
        select: context.expression(required_attr(node, "select")?, node)?,
        sorts,
        body: body.into(),
    })
}

fn compile_choose(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<Instruction> {
    let mut branches = vec![];
    let mut otherwise = Arc::from([]);
    let mut saw_otherwise = false;
    for child in node.children() {
        if child.is_text() {
            if is_ignorable_stylesheet_text(child) {
                continue;
            }
            return Err(Error::Static(
                "xsl:choose does not permit character data".into(),
            ));
        }
        if !child.is_element() {
            continue;
        }
        if child.has_tag_name((XSLT_NS, "when")) && !saw_otherwise {
            validate_instruction_attributes(child, context.forward)?;
            branches.push((
                context.expression(required_attr(child, "test")?, child)?,
                compile_sequence(child.children(), &context.descend()?)?,
            ));
        } else if child.has_tag_name((XSLT_NS, "otherwise")) {
            validate_instruction_attributes(child, context.forward)?;
            if saw_otherwise {
                return Err(Error::Static(
                    "xsl:choose permits only one xsl:otherwise".into(),
                ));
            }
            saw_otherwise = true;
            otherwise = compile_sequence(child.children(), &context.descend()?)?;
        } else {
            return Err(Error::Static(
                "xsl:choose accepts only xsl:when and xsl:otherwise".into(),
            ));
        }
    }
    if branches.is_empty() {
        return Err(Error::Static("xsl:choose requires xsl:when".into()));
    }
    Ok(Instruction::Choose {
        branches,
        otherwise,
    })
}

fn compile_element(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<Instruction> {
    Ok(Instruction::Element {
        base_uri: context.static_base(node),
        name: parse_avt(required_attr(node, "name")?, node, context)?,
        namespace: node
            .attribute("namespace")
            .map(|value| parse_avt(value, node, context))
            .transpose()?,
        body: compile_sequence(node.children(), context)?,
        attribute_sets: qname_list_attr(node, "use-attribute-sets")?,
        namespaces: computed_element_namespaces(node),
    })
}

fn compile_attribute(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<Instruction> {
    Ok(Instruction::Attribute {
        name: parse_avt(required_attr(node, "name")?, node, context)?,
        namespace: node
            .attribute("namespace")
            .map(|value| parse_avt(value, node, context))
            .transpose()?,
        body: compile_sequence(node.children(), context)?,
        namespaces: namespaces(node),
    })
}

fn compile_instruction(
    node: roxmltree::Node<'_, '_>,
    context: CompileContext,
) -> Result<Instruction> {
    if node.has_tag_name((EXSLT_FUNCTIONS_NS, "result")) {
        return compile_function_result(node, &context);
    }
    if node.tag_name().namespace() != Some(XSLT_NS) {
        if is_extension_element(node, context.prefix_lists)? {
            return compile_extension_instruction(node, &context);
        }
        return compile_literal_element(node, context);
    }
    validate_instruction_attributes(node, context.forward)?;
    let sequence = || compile_sequence(node.children(), &context);
    Ok(match node.tag_name().name() {
        "apply-templates" => compile_apply_templates(node, &context)?,
        "apply-imports" => {
            require_empty_instruction(node)?;
            Instruction::ApplyImports
        }
        "call-template" => compile_call_template(node, &context)?,
        "for-each" => compile_for_each(node, &context)?,
        "if" => Instruction::If {
            test: context.expression(required_attr(node, "test")?, node)?,
            body: sequence()?,
        },
        "choose" => compile_choose(node, &context)?,
        "value-of" => {
            require_empty_instruction(node)?;
            Instruction::ValueOf {
                select: context.expression(required_attr(node, "select")?, node)?,
                disable_output_escaping: instruction_yes_no(
                    node,
                    "disable-output-escaping",
                    context.forward,
                )?,
            }
        }
        "copy-of" => {
            require_empty_instruction(node)?;
            Instruction::CopyOf {
                select: context.expression(required_attr(node, "select")?, node)?,
                base_uri: context.static_base(node),
            }
        }
        "copy" => Instruction::Copy {
            base_uri: context.static_base(node),
            body: sequence()?,
            attribute_sets: qname_list_attr(node, "use-attribute-sets")?,
        },
        "element" => compile_element(node, &context)?,
        "attribute" => compile_attribute(node, &context)?,
        "text" => {
            if node
                .children()
                .any(|child| !child.is_text() && !child.is_comment() && !child.is_pi())
            {
                return Err(Error::Static("xsl:text may contain only text".into()));
            }
            Instruction::Text(
                node.children()
                    .filter(roxmltree::Node::is_text)
                    .filter_map(|child| child.text())
                    .collect(),
                instruction_yes_no(node, "disable-output-escaping", context.forward)?,
            )
        }
        "comment" => Instruction::Comment(sequence()?),
        "processing-instruction" => Instruction::Processing {
            name: parse_avt(required_attr(node, "name")?, node, &context)?,
            body: sequence()?,
        },
        "number" => Instruction::Number(compile_number(node, &context)?),
        "variable" => Instruction::Variable(compile_variable(node, &context)?),
        "param" => {
            return Err(Error::Static(
                "xsl:param must precede template content".into(),
            ));
        }
        "message" => Instruction::Message {
            terminate: instruction_yes_no(node, "terminate", context.forward)?,
            body: sequence()?,
        },
        "fallback" => {
            return Err(Error::Static(
                "xsl:fallback is permitted only as a child of an extension instruction".into(),
            ));
        }
        _unknown if context.forward => compile_fallback(node, &context, |_| Ok(()))?,
        unknown => {
            return Err(Error::Static(format!(
                "unknown XSLT instruction xsl:{unknown}"
            )));
        }
    })
}

fn push_with_param(
    parameters: &mut Vec<WithParam>,
    names: &mut HashSet<ExpandedName>,
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<()> {
    let variable = compile_variable(node, context)?;
    if !names.insert(variable.name.clone()) {
        return Err(Error::Static(format!(
            "duplicate xsl:with-param binding `{}`",
            variable.name.local
        )));
    }
    parameters.push(WithParam { variable });
    Ok(())
}

fn is_xml_whitespace_only(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
}

fn is_ignorable_stylesheet_text(node: roxmltree::Node<'_, '_>) -> bool {
    node.is_text()
        && node.text().is_some_and(is_xml_whitespace_only)
        && !stylesheet_space_is_preserved(node)
}

fn is_ignorable_stylesheet_child(node: roxmltree::Node<'_, '_>) -> bool {
    !node.is_element() && (!node.is_text() || is_ignorable_stylesheet_text(node))
}

fn require_empty_instruction(node: roxmltree::Node<'_, '_>) -> Result<()> {
    if node.children().any(|child| {
        child.is_element() || (child.is_text() && !is_ignorable_stylesheet_text(child))
    }) {
        return Err(Error::Static(format!(
            "xsl:{} must be empty",
            node.tag_name().name()
        )));
    }
    Ok(())
}

fn validate_instruction_attributes(node: roxmltree::Node<'_, '_>, forward: bool) -> Result<()> {
    let allowed: &[&str] = match node.tag_name().name() {
        "apply-templates" => &["select", "mode"],
        "apply-imports" | "choose" | "otherwise" | "comment" | "fallback" => &[],
        "call-template" | "processing-instruction" => &["name"],
        "for-each" | "copy-of" => &["select"],
        "if" | "when" => &["test"],
        "value-of" => &["select", "disable-output-escaping"],
        "copy" => &["use-attribute-sets"],
        "element" => &["name", "namespace", "use-attribute-sets"],
        "attribute" => &["name", "namespace"],
        "text" => &["disable-output-escaping"],
        "number" => &[
            "value",
            "count",
            "from",
            "level",
            "format",
            "lang",
            "letter-value",
            "grouping-separator",
            "grouping-size",
        ],
        "variable" | "param" | "with-param" => &["name", "select"],
        "message" => &["terminate"],
        "sort" => &["select", "lang", "data-type", "order", "case-order"],
        _ => return Ok(()),
    };
    reject_unknown_attributes(node, allowed, forward)
}

fn reject_unknown_attributes(
    node: roxmltree::Node<'_, '_>,
    allowed: &[&str],
    forward: bool,
) -> Result<()> {
    for attribute in node.attributes() {
        if attribute.namespace().is_none() && !allowed.contains(&attribute.name()) && !forward {
            return Err(Error::Static(format!(
                "xsl:{} does not permit unqualified attribute {}",
                node.tag_name().name(),
                attribute.name()
            )));
        }
    }
    Ok(())
}

fn validate_top_level_declaration_attributes(
    root: roxmltree::Node<'_, '_>,
    forward: bool,
) -> Result<()> {
    // XSLT 1.0 §2.2 and each declaration's Element Syntax define closed unqualified
    // attribute sets; forward-compatible behavior is specified by §2.5:
    // https://www.w3.org/TR/1999/REC-xslt-19991116
    reject_unknown_attributes(
        root,
        &[
            "version",
            "id",
            "extension-element-prefixes",
            "exclude-result-prefixes",
        ],
        forward,
    )?;
    for node in root.children().filter(roxmltree::Node::is_element) {
        let allowed: Option<&[&str]> = if node.has_tag_name((EXSLT_FUNCTIONS_NS, "function")) {
            Some(&["name"])
        } else if node.tag_name().namespace() == Some(XSLT_NS) {
            match node.tag_name().name() {
                "import" | "include" => Some(&["href"]),
                "template" => Some(&["match", "name", "priority", "mode"]),
                "variable" | "param" => Some(&["name", "select"]),
                "output" => Some(&[
                    "method",
                    "version",
                    "encoding",
                    "omit-xml-declaration",
                    "standalone",
                    "doctype-public",
                    "doctype-system",
                    "cdata-section-elements",
                    "indent",
                    "media-type",
                ]),
                "strip-space" | "preserve-space" => Some(&["elements"]),
                "key" => Some(&["name", "match", "use"]),
                "decimal-format" => Some(&[
                    "name",
                    "decimal-separator",
                    "grouping-separator",
                    "infinity",
                    "minus-sign",
                    "NaN",
                    "percent",
                    "per-mille",
                    "zero-digit",
                    "digit",
                    "pattern-separator",
                ]),
                "namespace-alias" => Some(&["stylesheet-prefix", "result-prefix"]),
                "attribute-set" => Some(&["name", "use-attribute-sets"]),
                _ => None,
            }
        } else {
            None
        };
        if let Some(allowed) = allowed {
            reject_unknown_attributes(node, allowed, forward)?;
        }
    }
    Ok(())
}

fn validate_exslt_function_result_structure(function: roxmltree::Node<'_, '_>) -> Result<()> {
    // EXSLT func:result v3, paragraphs after "Element Syntax", require no following element
    // except xsl:fallback and forbid nesting in func:result or variable bindings:
    // https://exslt.github.io/func/result/
    for result in function
        .descendants()
        .filter(|node| node.has_tag_name((EXSLT_FUNCTIONS_NS, "result")))
    {
        if result
            .next_siblings()
            .skip(1)
            .filter(roxmltree::Node::is_element)
            .any(|sibling| !sibling.has_tag_name((XSLT_NS, "fallback")))
        {
            return Err(Error::Static(
                "func:result may only be followed by xsl:fallback elements".into(),
            ));
        }
        for ancestor in result
            .ancestors()
            .skip(1)
            .take_while(|ancestor| ancestor.id() != function.id())
        {
            if ancestor.has_tag_name((EXSLT_FUNCTIONS_NS, "result")) {
                return Err(Error::Static(
                    "func:result cannot occur inside another func:result".into(),
                ));
            }
            if ancestor.has_tag_name((XSLT_NS, "variable"))
                || ancestor.has_tag_name((XSLT_NS, "param"))
            {
                return Err(Error::Static(
                    "func:result cannot occur inside an xsl:variable or xsl:param binding".into(),
                ));
            }
        }
    }
    Ok(())
}

fn is_extension_element(
    node: roxmltree::Node<'_, '_>,
    prefix_lists: UnboundPrefixLists,
) -> Result<bool> {
    let Some(namespace) = node.tag_name().namespace() else {
        return Ok(false);
    };
    for ancestor in node.ancestors().filter(roxmltree::Node::is_element) {
        let Some(_) = ancestor
            .attribute((XSLT_NS, "extension-element-prefixes"))
            .or_else(|| {
                (ancestor.tag_name().namespace() == Some(XSLT_NS))
                    .then(|| ancestor.attribute("extension-element-prefixes"))
                    .flatten()
            })
        else {
            continue;
        };
        let mut extension = false;
        visit_namespace_prefix_attribute(
            ancestor,
            "extension-element-prefixes",
            forward_compatible_at(ancestor)?,
            prefix_lists,
            |resolved| extension |= resolved == namespace,
        )?;
        if extension {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_exslt_function_declaration(
    node: roxmltree::Node<'_, '_>,
    prefix_lists: UnboundPrefixLists,
) -> Result<bool> {
    Ok(node.has_tag_name((EXSLT_FUNCTIONS_NS, "function"))
        && is_extension_element(node, prefix_lists)?)
}

fn forward_compatible_at(node: roxmltree::Node<'_, '_>) -> Result<bool> {
    for ancestor in node.ancestors().filter(roxmltree::Node::is_element) {
        if let Some(forward) = local_forward_compatible(ancestor)? {
            return Ok(forward);
        }
    }
    Ok(false)
}

fn local_forward_compatible(node: roxmltree::Node<'_, '_>) -> Result<Option<bool>> {
    let version = if node.has_tag_name((XSLT_NS, "stylesheet"))
        || node.has_tag_name((XSLT_NS, "transform"))
    {
        node.attribute("version")
    } else {
        node.attribute((XSLT_NS, "version"))
    };
    version
        .map(stylesheet_version_is_forward_compatible)
        .transpose()
}
fn compile_literal_element(
    node: roxmltree::Node<'_, '_>,
    context: CompileContext,
) -> Result<Instruction> {
    let context = context.with_literal_version(node)?;
    validate_literal_result_attributes(node, context.forward)?;
    let prefix = element_prefix(node);
    let attributes: Vec<LiteralAttribute> = node
        .attributes()
        .filter(|a| a.namespace() != Some(XSLT_NS))
        .map(|a| {
            Ok(LiteralAttribute {
                name: ExpandedName::new(a.namespace(), a.name()),
                prefix: attribute_prefix(node, a),
                value: parse_avt(a.value(), node, &context)?,
            })
        })
        .collect::<Result<_>>()?;
    let excluded = excluded_result_namespaces(node, context.prefix_lists)?;
    let mut used_prefixes = HashSet::new();
    if node.tag_name().namespace().is_some() {
        used_prefixes.insert(prefix.as_deref());
    }
    used_prefixes.extend(
        attributes
            .iter()
            .filter(|attribute| attribute.name.namespace.is_some())
            .map(|attribute| attribute.prefix.as_deref()),
    );
    let namespaces = node
        .namespaces()
        .filter(|n| n.uri() != XSLT_NS)
        .filter(|namespace| {
            used_prefixes.contains(&namespace.name()) || !excluded.contains(namespace.uri())
        })
        .map(|n| Namespace {
            prefix: n.name().map(str::to_owned),
            uri: n.uri().to_owned(),
        })
        .collect();
    let attribute_sets: Vec<ExpandedName> = node
        .attribute((XSLT_NS, "use-attribute-sets"))
        .map(|v| {
            v.split_ascii_whitespace()
                .map(|q| required_qname(node, q))
                .collect()
        })
        .transpose()?
        .unwrap_or_default();
    // An attribute set's xml:base and the element's own write one attribute,
    // so the set's refines the base the element is created under.
    let outer_base = (node.attribute((XML_NS, "base")).is_some() && !attribute_sets.is_empty())
        .then(|| node.parent().map(|parent| context.static_base(parent)))
        .flatten();
    Ok(Instruction::LiteralElement {
        base_uri: context.static_base(node),
        outer_base,
        name: ExpandedName::new(node.tag_name().namespace(), node.tag_name().name()),
        prefix,
        attributes,
        namespaces,
        children: compile_sequence(node.children(), &context)?,
        attribute_sets,
    })
}

fn validate_literal_result_attributes(
    node: roxmltree::Node<'_, '_>,
    forward_compatible: bool,
) -> Result<()> {
    // XSLT 1.0 section 7.1.1 defines the complete set of XSLT-namespace control attributes on a
    // literal result element; section 2.5 permits unknown attributes only in FCP.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#literal-result-element
    // https://www.w3.org/TR/1999/REC-xslt-19991116#forwards
    const ALLOWED: &[&str] = &[
        "version",
        "extension-element-prefixes",
        "exclude-result-prefixes",
        "use-attribute-sets",
    ];
    if forward_compatible {
        return Ok(());
    }
    if let Some(attribute) = node.attributes().find(|attribute| {
        attribute.namespace() == Some(XSLT_NS) && !ALLOWED.contains(&attribute.name())
    }) {
        return Err(Error::Static(format!(
            "literal result element {} does not permit xsl:{}",
            node.tag_name().name(),
            attribute.name()
        )));
    }
    Ok(())
}

fn excluded_result_namespaces(
    node: roxmltree::Node<'_, '_>,
    prefix_lists: UnboundPrefixLists,
) -> Result<HashSet<String>> {
    let mut excluded = HashSet::new();
    if node.ancestors().any(|ancestor| {
        ancestor.has_tag_name((XSLT_NS, "variable")) || ancestor.has_tag_name((XSLT_NS, "param"))
    }) && let Some(stylesheet) = node.ancestors().find(|ancestor| {
        ancestor.has_tag_name((XSLT_NS, "stylesheet"))
            || ancestor.has_tag_name((XSLT_NS, "transform"))
    }) {
        for function in stylesheet.children() {
            if !is_exslt_function_declaration(function, prefix_lists)? {
                continue;
            }
            if let Some((prefix, _)) = function
                .attribute("name")
                .and_then(|name| name.split_once(':'))
                && let Some(namespace) = function.lookup_namespace_uri(Some(prefix))
            {
                excluded.insert(namespace.to_owned());
            }
        }
    }
    let mut ancestors = node
        .ancestors()
        .filter(roxmltree::Node::is_element)
        .collect::<Vec<_>>();
    ancestors.reverse();
    let mut forward_compatible = false;
    for ancestor in ancestors {
        if let Some(local) = local_forward_compatible(ancestor)? {
            forward_compatible = local;
        }
        if is_exslt_function_declaration(ancestor, prefix_lists)?
            && let Some((prefix, _)) = ancestor
                .attribute("name")
                .and_then(|name| name.split_once(':'))
            && let Some(namespace) = ancestor.lookup_namespace_uri(Some(prefix))
        {
            // libexslt treats the namespace naming a stylesheet-defined function
            // as implementation vocabulary, not as a namespace to copy into its
            // result-tree fragment.
            excluded.insert(namespace.to_owned());
        }
        for attribute in ["exclude-result-prefixes", "extension-element-prefixes"] {
            visit_namespace_prefix_attribute(
                ancestor,
                attribute,
                forward_compatible,
                prefix_lists,
                |namespace| {
                    excluded.insert(namespace.to_owned());
                },
            )?;
        }
    }
    Ok(excluded)
}

fn validate_namespace_prefix_attributes(
    node: roxmltree::Node<'_, '_>,
    forward_compatible: bool,
    prefix_lists: UnboundPrefixLists,
) -> Result<()> {
    for attribute in ["exclude-result-prefixes", "extension-element-prefixes"] {
        visit_namespace_prefix_attribute(
            node,
            attribute,
            forward_compatible,
            prefix_lists,
            |_| {},
        )?;
    }
    Ok(())
}

fn visit_namespace_prefix_attribute(
    node: roxmltree::Node<'_, '_>,
    attribute: &str,
    forward_compatible: bool,
    prefix_lists: UnboundPrefixLists,
    mut visit: impl FnMut(&str),
) -> Result<()> {
    let value = if node.tag_name().namespace() == Some(XSLT_NS) {
        node.attribute(attribute)
    } else {
        node.attribute((XSLT_NS, attribute))
    };
    let Some(value) = value else {
        return Ok(());
    };
    let validate = || -> Result<()> {
        let mut tokens = value.split_ascii_whitespace().peekable();
        if tokens.peek().is_none() {
            return Err(Error::Static(format!(
                "{attribute} requires at least one namespace prefix token"
            )));
        }
        for token in tokens {
            if token == "#all" {
                return Err(Error::Static(format!(
                    "{attribute} does not permit #all in XSLT 1.0"
                )));
            }
            if token != "#default" && !is_ncname(token) {
                return Err(Error::Static(format!(
                    "{attribute} contains invalid prefix token {token}"
                )));
            }
            let prefix = (token != "#default").then_some(token);
            if node.lookup_namespace_uri(prefix).is_none()
                && prefix_lists == UnboundPrefixLists::Reject
            {
                return Err(Error::Static(format!(
                    "{attribute} prefix {token} is not bound"
                )));
            }
        }
        Ok(())
    };
    if let Err(error) = validate() {
        // XSLT 1.0 section 2.5 treats this token list as one optional attribute: an unsupported
        // value is ignored as a whole in forwards-compatible mode, without partial effects.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#forwards
        if forward_compatible {
            return Ok(());
        }
        return Err(error);
    }
    for token in value.split_ascii_whitespace() {
        let prefix = (token != "#default").then_some(token);
        // Validation admitted an unbound prefix only when it is to be ignored.
        if let Some(namespace) = node.lookup_namespace_uri(prefix) {
            visit(namespace);
        }
    }
    Ok(())
}
fn validate_local_binding_scope(
    node: roxmltree::Node<'_, '_>,
    name: &ExpandedName,
    context: &CompileContext,
) -> Result<()> {
    // This also rejects duplicate leading xsl:param declarations: the first parameter is visible
    // to the second under XSLT 1.0 section 11.5, even when different prefixes expand to one name.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#local-variables
    if !node.has_tag_name((XSLT_NS, "variable")) && !node.has_tag_name((XSLT_NS, "param")) {
        return Ok(());
    }
    let Some(parent) = node.parent_element() else {
        return Ok(());
    };
    if parent.has_tag_name((XSLT_NS, "stylesheet")) || parent.has_tag_name((XSLT_NS, "transform")) {
        return Ok(());
    }

    if context.has_visible_local_binding(node, name) {
        return Err(Error::Static(format!(
            "local binding {} shadows a still-visible template variable",
            name.local
        )));
    }
    Ok(())
}

fn compile_variable(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext<'_>,
) -> Result<Variable> {
    validate_instruction_attributes(node, context.forward)?;
    let name = required_qname_attr(node, "name")?;
    validate_local_binding_scope(node, &name, context)?;
    let select = node
        .attribute("select")
        .map(|value| context.expression(value, node))
        .transpose()?;
    let base_uri = context.static_base(node);
    let body = compile_sequence(node.children(), context)?;
    if select.is_some() && !body.is_empty() {
        return Err(Error::Static(
            "variable with select cannot have content".into(),
        ));
    }
    let variable = Variable {
        name,
        select,
        content: body,
        base_uri,
    };
    context.register_local_binding(node, &variable.name)?;
    Ok(variable)
}

fn compile_sort(node: roxmltree::Node<'_, '_>, context: &CompileContext) -> Result<Sort> {
    validate_instruction_attributes(node, context.forward)?;
    require_empty_instruction(node)?;
    Ok(Sort {
        select: context.expression(node.attribute("select").unwrap_or("."), node)?,
        data_type: parse_avt(node.attribute("data-type").unwrap_or("text"), node, context)?,
        order: parse_avt(
            node.attribute("order").unwrap_or("ascending"),
            node,
            context,
        )?,
        case_order: node
            .attribute("case-order")
            .map(|value| parse_avt(value, node, context))
            .transpose()?,
        lang: node
            .attribute("lang")
            .map(|value| parse_avt(value, node, context))
            .transpose()?,
        forward_compatible: context.forward,
    })
}
fn compile_number(
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext,
) -> Result<NumberInstruction> {
    validate_instruction_attributes(node, context.forward)?;
    require_empty_instruction(node)?;
    let level = match node.attribute("level") {
        None | Some("single") => "single",
        Some(level @ ("multiple" | "any")) => level,
        // XSLT 1.0 section 2.5 requires unsupported values of optional attributes to be ignored
        // during forward-compatible processing, restoring the omitted `level` default.
        // https://www.w3.org/TR/1999/REC-xslt-19991116#forwards
        Some(_) if context.forward => "single",
        Some(level) => {
            return Err(Error::Static(format!(
                "xsl:number level must be single, multiple, or any, got `{level}`"
            )));
        }
    };
    Ok(NumberInstruction {
        value: node
            .attribute("value")
            .map(|value| context.expression(value, node))
            .transpose()?,
        count: node
            .attribute("count")
            .map(|v| Pattern::new(v, node, context.pattern_context(node), context.workspace))
            .transpose()?,
        from: node
            .attribute("from")
            .map(|v| Pattern::new(v, node, context.pattern_context(node), context.workspace))
            .transpose()?,
        level: level.into(),
        format: parse_avt(node.attribute("format").unwrap_or("1"), node, context)?,
        lang: node
            .attribute("lang")
            .map(|value| parse_avt(value, node, context))
            .transpose()?,
        letter_value: node
            .attribute("letter-value")
            .map(|value| parse_avt(value, node, context))
            .transpose()?,
        grouping_separator: node
            .attribute("grouping-separator")
            .map(|value| parse_avt(value, node, context))
            .transpose()?,
        grouping_size: node
            .attribute("grouping-size")
            .map(|value| parse_avt(value, node, context))
            .transpose()?,
        forward_compatible: context.forward,
    })
}
fn parse_avt(
    value: &str,
    node: roxmltree::Node<'_, '_>,
    context: &CompileContext,
) -> Result<AttributeValueTemplate> {
    let mut parts = vec![];
    let mut literal = String::new();
    let mut chars = value.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        match ch {
            '{' if chars.peek().is_some_and(|(_, c)| *c == '{') => {
                chars.next();
                literal.push('{');
            }
            '}' if chars.peek().is_some_and(|(_, c)| *c == '}') => {
                chars.next();
                literal.push('}');
            }
            '{' => {
                if !literal.is_empty() {
                    parts.push(AvtPart::Literal(std::mem::take(&mut literal)));
                }
                let mut quote = None;
                let end = loop {
                    let Some((end, c)) = chars.next() else {
                        return Err(context
                            .workspace
                            .static_error(format_args!("unterminated attribute value template")));
                    };
                    if matches!(c, '\'' | '"') {
                        if quote == Some(c) {
                            quote = None;
                        } else if quote.is_none() {
                            quote = Some(c);
                        }
                    }
                    if c == '}' && quote.is_none() {
                        break end;
                    }
                };
                // XPath 1.0 section 3.7 recognizes only XML S around tokens; Unicode trim
                // would silently reinterpret NBSP and other expression characters as layout.
                // https://www.w3.org/TR/1999/REC-xpath-19991116#exprlex
                parts.push(AvtPart::Expression(
                    context.expression(trim_xml_whitespace(&value[start + 1..end]), node)?,
                ));
            }
            '}' => {
                return Err(context
                    .workspace
                    .static_error(format_args!("unescaped }} in attribute value template")));
            }
            _ => literal.push(ch),
        }
    }
    if !literal.is_empty() {
        parts.push(AvtPart::Literal(literal));
    }
    Ok(AttributeValueTemplate(parts))
}
fn merge_output_property<T>(
    slot: &mut T,
    slot_precedence: &mut Option<usize>,
    incoming: T,
    precedence: usize,
) -> bool {
    match *slot_precedence {
        Some(existing) if existing > precedence => false,
        Some(existing) if existing == precedence => {
            // XSLT 1.0 section 16 permits recovery from a surviving conflict by selecting the
            // value occurring last, matching libxslt's compatibility contract.
            // https://www.w3.org/TR/1999/REC-xslt-19991116#output
            *slot = incoming;
            true
        }
        _ => {
            *slot = incoming;
            *slot_precedence = Some(precedence);
            true
        }
    }
}

fn merge_output(
    out: &mut OutputDefinition,
    properties: &mut OutputPropertyPrecedence,
    node: roxmltree::Node<'_, '_>,
    precedence: usize,
    forward: bool,
) -> Result<()> {
    // XSLT 1.0 section 16 defines xsl:output with EMPTY content.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#output
    require_empty_instruction(node)?;
    // XSLT 1.0 section 16 selects each scalar output property at highest import precedence;
    // equal-precedence recovery selects the last value. cdata-section-elements is the explicit
    // exception: names from every xsl:output form one union, regardless of import precedence.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#output
    if let Some(method) = node.attribute("method") {
        let method = match method {
            "xml" => Some(OutputMethod::Xml),
            "html" => Some(OutputMethod::Html),
            "text" => Some(OutputMethod::Text),
            // Section 2.5 requires an unsupported optional attribute value to be ignored during
            // forward-compatible processing, leaving the default output method unchanged.
            // https://www.w3.org/TR/1999/REC-xslt-19991116#forwards
            _ if forward => None,
            _ => return Err(Error::Static(format!("unsupported output method {method}"))),
        };
        if method.is_some_and(|method| {
            merge_output_property(&mut out.method, &mut properties.method, method, precedence)
        }) {
            out.explicit.method = true;
        }
    }
    if let Some(v) = node.attribute("version") {
        merge_output_property(
            &mut out.version,
            &mut properties.version,
            Some(v.into()),
            precedence,
        );
    }
    if let Some(v) = node.attribute("encoding")
        && merge_output_property(
            &mut out.encoding,
            &mut properties.encoding,
            v.into(),
            precedence,
        )
    {
        out.explicit.encoding = true;
    }
    if let Some(value) = node
        .attribute("omit-xml-declaration")
        .map(|value| optional_yes_no(value, forward))
        .transpose()?
        .flatten()
    {
        merge_output_property(
            &mut out.omit_xml_declaration,
            &mut properties.omit_xml_declaration,
            value,
            precedence,
        );
    }
    if let Some(value) = node
        .attribute("standalone")
        .map(|value| optional_yes_no(value, forward))
        .transpose()?
        .flatten()
    {
        merge_output_property(
            &mut out.standalone,
            &mut properties.standalone,
            Some(value),
            precedence,
        );
    }
    if let Some(v) = node.attribute("doctype-public") {
        merge_output_property(
            &mut out.doctype_public,
            &mut properties.doctype_public,
            Some(v.into()),
            precedence,
        );
    }
    if let Some(v) = node.attribute("doctype-system") {
        merge_output_property(
            &mut out.doctype_system,
            &mut properties.doctype_system,
            Some(v.into()),
            precedence,
        );
    }
    if let Some(value) = node
        .attribute("indent")
        .map(|value| optional_yes_no(value, forward))
        .transpose()?
        .flatten()
        && merge_output_property(&mut out.indent, &mut properties.indent, value, precedence)
    {
        out.explicit.indent = true;
    }
    if let Some(v) = node.attribute("media-type") {
        merge_output_property(
            &mut out.media_type,
            &mut properties.media_type,
            Some(v.into()),
            precedence,
        );
    }
    merge_cdata_output(out, node, forward)
}

fn merge_cdata_output(
    out: &mut OutputDefinition,
    node: roxmltree::Node<'_, '_>,
    forward: bool,
) -> Result<()> {
    if let Some(v) = node.attribute("cdata-section-elements") {
        let names = v
            .split_ascii_whitespace()
            .map(|name| required_cdata_output_qname(node, name))
            .collect::<Result<Vec<_>>>();
        match names {
            Ok(names) => out.cdata_section_elements.extend(names),
            // Section 2.5 ignores the optional attribute as one property in FCP. Parsing before
            // mutation prevents a valid prefix of an invalid QName list from leaking through.
            // https://www.w3.org/TR/1999/REC-xslt-19991116#forwards
            Err(_) if forward => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
impl NameTest {
    fn parse(value: &str, node: roxmltree::Node<'_, '_>) -> Result<Self> {
        if value == "*" {
            return Ok(Self {
                namespace: NamespaceTest::Any,
                local: None,
            });
        }
        if let Some((prefix, local)) = value.split_once(':') {
            if !is_ncname(prefix) || (local != "*" && !is_ncname(local)) {
                return Err(Error::Static(format!(
                    "invalid whitespace-rule name test `{value}`"
                )));
            }
            let namespace = node
                .lookup_namespace_uri(Some(prefix))
                .ok_or_else(|| Error::Static(format!("unbound prefix {prefix}")))?;
            Ok(Self {
                namespace: NamespaceTest::Exact(namespace.into()),
                local: (local != "*").then(|| local.into()),
            })
        } else {
            if !is_ncname(value) {
                return Err(Error::Static(format!(
                    "invalid whitespace-rule name test `{value}`"
                )));
            }
            Ok(Self {
                namespace: NamespaceTest::None,
                local: Some(value.into()),
            })
        }
    }
}
impl DecimalFormat {
    fn parse(node: roxmltree::Node<'_, '_>) -> Result<Self> {
        fn one(node: roxmltree::Node<'_, '_>, name: &str, default: char) -> Result<char> {
            node.attribute(name).map_or(Ok(default), |v| {
                let mut c = v.chars();
                let first = c
                    .next()
                    .ok_or_else(|| Error::Static(format!("empty {name}")))?;
                if c.next().is_some() {
                    return Err(Error::Static(format!("{name} must be one character")));
                }
                Ok(first)
            })
        }
        let format = Self {
            name: optional_qname_attr(node, "name")?,
            decimal_separator: one(node, "decimal-separator", '.')?,
            grouping_separator: one(node, "grouping-separator", ',')?,
            infinity: node.attribute("infinity").unwrap_or("Infinity").into(),
            minus_sign: one(node, "minus-sign", '-')?,
            nan: node.attribute("NaN").unwrap_or("NaN").into(),
            percent: one(node, "percent", '%')?,
            per_mille: one(node, "per-mille", '‰')?,
            zero_digit: one(node, "zero-digit", '0')?,
            digit: one(node, "digit", '#')?,
            pattern_separator: one(node, "pattern-separator", ';')?,
        };
        format.validate()?;
        Ok(format)
    }

    fn validate(&self) -> Result<()> {
        if unicode_decimal_value(self.zero_digit) != Some(0) {
            return Err(Error::Static(
                "xsl:decimal-format zero-digit must have Unicode decimal value zero".into(),
            ));
        }
        let syntax = [
            ("decimal-separator", self.decimal_separator),
            ("grouping-separator", self.grouping_separator),
            ("percent", self.percent),
            ("per-mille", self.per_mille),
            ("zero-digit", self.zero_digit),
            ("digit", self.digit),
            ("pattern-separator", self.pattern_separator),
        ];
        for (index, (name, value)) in syntax.iter().enumerate() {
            if let Some((other, _)) = syntax[index + 1..]
                .iter()
                .find(|(_, candidate)| candidate == value)
            {
                return Err(Error::Static(format!(
                    "xsl:decimal-format {name} and {other} must be distinct"
                )));
            }
        }
        Ok(())
    }

    fn conflict(&self) -> Error {
        Error::Static(format!(
            "conflicting xsl:decimal-format declaration for {}",
            self.name
                .as_ref()
                .map_or("the default format", |name| name.local.as_str())
        ))
    }
}

fn validate_key_dependency_expression(
    attribute: &str,
    source: &str,
    workspace: CompileWorkspace<'_>,
) -> Result<()> {
    if contains_variable_reference(source) {
        return Err(workspace.static_error(format_args!(
            "xsl:key {attribute} must not contain a variable reference"
        )));
    }
    if super::expression::has_unprefixed_function_call(source, "key") {
        return Err(workspace.static_error(format_args!("xsl:key {attribute} must not call key()")));
    }
    Ok(())
}
impl AttributeSet {
    fn parse(
        node: roxmltree::Node<'_, '_>,
        context: &CompileContext<'_>,
        precedence: usize,
        order: usize,
    ) -> Result<Self> {
        if node
            .children()
            .any(|child| child.is_text() && !is_ignorable_stylesheet_text(child))
        {
            return Err(Error::Static(
                "xsl:attribute-set may contain only xsl:attribute".into(),
            ));
        }
        let uses = node
            .attribute("use-attribute-sets")
            .map(|v| {
                v.split_ascii_whitespace()
                    .map(|q| required_qname(node, q))
                    .collect()
            })
            .transpose()?
            .unwrap_or_default();
        let attributes = node
            .children()
            .filter(roxmltree::Node::is_element)
            .map(|child| compile_instruction(child, context.descend()?))
            .collect::<Result<Vec<_>>>()?;
        if attributes
            .iter()
            .any(|i| !matches!(i, Instruction::Attribute { .. }))
        {
            return Err(Error::Static(
                "xsl:attribute-set may contain only xsl:attribute".into(),
            ));
        }
        Ok(Self {
            name: required_qname_attr(node, "name")?,
            uses,
            attributes: attributes.into(),
            precedence,
            order,
        })
    }
}
fn namespaces(node: roxmltree::Node<'_, '_>) -> Vec<(String, String)> {
    let count = node
        .namespaces()
        .filter(|namespace| namespace.name().is_some())
        .count();
    let mut result = Vec::with_capacity(count);
    for namespace in node.namespaces() {
        if let Some(prefix) = namespace.name() {
            result.push((prefix.into(), namespace.uri().into()));
        }
    }
    result
}

fn namespace_copy_bytes(
    node: roxmltree::Node<'_, '_>,
    shared: bool,
    workspace: CompileWorkspace<'_>,
) -> Result<usize> {
    // Shared bindings also keep one prefix-index slot per binding.
    let binding = std::mem::size_of::<(String, String)>()
        + if shared {
            std::mem::size_of::<usize>()
        } else {
            0
        };
    let mut bytes = 0usize;
    for namespace in node.namespaces() {
        if let Some(prefix) = namespace.name() {
            bytes = bytes
                .checked_add(binding)
                .and_then(|bytes| bytes.checked_add(prefix.len()))
                .and_then(|bytes| bytes.checked_add(namespace.uri().len()))
                .ok_or_else(|| workspace.overflow())?;
        }
    }
    if shared {
        bytes = bytes
            .checked_add(std::mem::size_of::<NamespaceBindings>())
            .and_then(|bytes| bytes.checked_add(2 * std::mem::size_of::<usize>()))
            .ok_or_else(|| workspace.overflow())?;
    }
    if bytes > isize::MAX as usize {
        return Err(workspace.overflow());
    }
    Ok(bytes)
}

fn computed_element_namespaces(node: roxmltree::Node<'_, '_>) -> Vec<(String, String)> {
    node.namespaces()
        .map(|namespace| {
            (
                namespace.name().unwrap_or_default().into(),
                namespace.uri().into(),
            )
        })
        .collect()
}
fn required_attr<'a>(node: roxmltree::Node<'a, '_>, name: &str) -> Result<&'a str> {
    node.attribute(name)
        .ok_or_else(|| Error::Static(format!("xsl:{} requires {name}", node.tag_name().name())))
}

fn required_qname_attr(node: roxmltree::Node<'_, '_>, name: &str) -> Result<ExpandedName> {
    required_qname(node, required_attr(node, name)?)
}
fn qname_list_attr(node: roxmltree::Node<'_, '_>, name: &str) -> Result<Vec<ExpandedName>> {
    node.attribute(name)
        .map(|value| {
            value
                .split_ascii_whitespace()
                .map(|name| required_qname(node, name))
                .collect()
        })
        .transpose()
        .map(Option::unwrap_or_default)
}
fn optional_qname_attr(node: roxmltree::Node<'_, '_>, name: &str) -> Result<Option<ExpandedName>> {
    node.attribute(name)
        .map(|v| required_qname(node, v))
        .transpose()
}
fn required_qname(node: roxmltree::Node<'_, '_>, value: &str) -> Result<ExpandedName> {
    if let Some((prefix, local)) = value.split_once(':') {
        if !is_ncname(prefix) || !is_ncname(local) || local.contains(':') {
            return Err(Error::Static(format!("invalid QName {value}")));
        }
        let uri = node
            .lookup_namespace_uri(Some(prefix))
            .ok_or_else(|| Error::Static(format!("unbound prefix {prefix}")))?;
        // Namespaces in XML 1.0 section 2 permits URI references, and RFC 2396 section 4
        // classifies a fragment-only reference as relative; XSLT 1.0 does not narrow it.
        // https://www.w3.org/TR/REC-xml-names/#ns-decl
        // https://www.rfc-editor.org/rfc/rfc2396#section-4
        Ok(ExpandedName::new(Some(uri), local))
    } else {
        if !is_ncname(value) {
            return Err(Error::Static(format!("invalid QName {value}")));
        }
        Ok(ExpandedName::new(None::<String>, value))
    }
}

fn required_cdata_output_qname(node: roxmltree::Node<'_, '_>, value: &str) -> Result<ExpandedName> {
    let mut name = required_qname(node, value)?;
    // XSLT 1.0 section 16.1 makes cdata-section-elements the explicit exception to the
    // stylesheet QName rule: its unprefixed names use the xsl:output default namespace.
    if !value.contains(':') {
        name.namespace = node.lookup_namespace_uri(None).map(str::to_owned);
    }
    Ok(name)
}

fn attribute_prefix(
    node: roxmltree::Node<'_, '_>,
    attribute: roxmltree::Attribute<'_, '_>,
) -> Option<String> {
    lexical_prefix_at(
        node.document().input_text(),
        attribute.range().start,
        attribute.name(),
    )
}

fn element_prefix(node: roxmltree::Node<'_, '_>) -> Option<String> {
    lexical_prefix_at(
        node.document().input_text(),
        node.range().start.saturating_add(1),
        node.tag_name().name(),
    )
}

fn lexical_prefix_at(source: &str, offset: usize, local: &str) -> Option<String> {
    let lexical = source
        .get(offset..)?
        .split(|character: char| {
            character.is_ascii_whitespace() || matches!(character, '=' | '/' | '>')
        })
        .next()?;
    lexical
        .strip_suffix(local)?
        .strip_suffix(':')
        .map(str::to_owned)
}

fn instruction_yes_no(
    node: roxmltree::Node<'_, '_>,
    name: &str,
    forward_compatible: bool,
) -> Result<bool> {
    // XSLT 1.0 section 2.5 requires unsupported optional attribute values to be
    // ignored in forward-compatible mode, which restores the attribute default.
    // https://www.w3.org/TR/1999/REC-xslt-19991116#forwards
    node.attribute(name)
        .map(|value| optional_yes_no(value, forward_compatible))
        .transpose()
        .map(|value| value.flatten().unwrap_or(false))
}

fn optional_yes_no(value: &str, forward_compatible: bool) -> Result<Option<bool>> {
    match value {
        "yes" => Ok(Some(true)),
        "no" => Ok(Some(false)),
        _ if forward_compatible => Ok(None),
        _ => Err(Error::Static(format!("expected yes or no, got {value}"))),
    }
}

#[cfg(all(test, not(feature = "embedded")))]
mod tests;
