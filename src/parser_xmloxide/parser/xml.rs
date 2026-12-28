//! Core XML 1.0 parser state machine.
//!
//! Implements a hand-rolled recursive descent parser for XML 1.0 (Fifth Edition).
//! See <https://www.w3.org/TR/xml/> for the specification.

use core::ops::Range;

use crate::xml::dom::storage::names::{NameStorage, Names};
use crate::xml::dom::storage::{Native, Storage, Values};
use crate::xml::dom::{LimitCounter, ParseLimits};

use crate::parser_xmloxide::error::{ErrorSeverity, ParseDiagnostic};
use crate::parser_xmloxide::tree::{Attribute, Document, NodeId, NodeKind};
use crate::parser_xmloxide::validation::dtd::{
    AttributeDecl, AttributeDefault, AttributeType, EntityKind, parse_dtd_in, serialize_dtd_in,
};

pub(crate) mod window;

use super::ParseOptions;
use super::input::{
    NamespaceResolver, ParserInput, XML_NAMESPACE, XMLNS_NAMESPACE, find_invalid_xml_char,
    may_contain_invalid_xml_chars, parse_cdata_content, parse_comment_content, parse_pi_content,
    parse_xml_decl, split_name,
};

type ParseError<S = Native> = crate::parser_xmloxide::error::ParseError<
    <S as Storage>::FrozenText,
    <S as Storage>::Values<ParseDiagnostic<<S as Storage>::FrozenText>>,
>;

struct QualifiedName<'a> {
    prefix: Option<&'a str>,
    local: &'a str,
}

impl core::fmt::Display for QualifiedName<'_> {
    fn fmt(&self, output: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if let Some(prefix) = self.prefix {
            write!(output, "{prefix}:")?;
        }
        output.write_str(self.local)
    }
}

/// Up to this many attributes or defaults, comparing all pairs is the least
/// work. The author of a document chooses their number, so more are sorted.
const PAIRED_ATTRIBUTES: usize = 8;

/// A name attributes are compared by: the local part, which differs most
/// often, and the prefix or the namespace.
type AttributeName<'a> = (&'a str, Option<&'a str>);

/// The name as written.
fn spelling<S: Storage>(attribute: &Attribute<S>) -> AttributeName<'_> {
    (&attribute.name, attribute.prefix.as_deref())
}

/// The expanded name; an attribute in no namespace repeats no other one that
/// is spelled differently.
fn expanded_name<S: Storage>(attribute: &Attribute<S>) -> Option<AttributeName<'_>> {
    let namespace = attribute.namespace.as_deref()?;
    Some((&attribute.name, Some(namespace)))
}

fn name_length((local, qualifier): AttributeName<'_>) -> usize {
    local.len() + qualifier.map_or(0, str::len)
}

/// The most comparisons that a binary search among `count` names takes.
fn search_depth(count: usize) -> usize {
    count.checked_ilog2().map_or(0, |depth| depth as usize + 1)
}

/// Admits work on `length` bytes that is done `times` times, however much that
/// is together.
fn charge_repeated<S: Storage>(
    storage: S,
    length: usize,
    times: usize,
) -> Result<(), crate::xml::dom::ParseError> {
    if let Some(work) = length.checked_mul(times) {
        return storage.charge(work);
    }
    (0..times).try_for_each(|_| storage.charge(length))
}

/// The positions of the attributes that have a `name`, ordered by it and then
/// by position.
fn order_by_name<S: Storage>(
    storage: S,
    attributes: &[Attribute<S>],
    name: impl for<'n> Fn(&'n Attribute<S>) -> Option<AttributeName<'n>>,
) -> Result<S::Values<usize>, crate::xml::dom::ParseError> {
    let mut order = storage.values(attributes.len())?;
    // The sort compares each name about twice at each depth. It is admitted
    // before it starts, because a comparison that fails would leave no order.
    let comparisons = 2 * search_depth(attributes.len());
    let mut length = 0usize;
    for (position, attribute) in attributes.iter().enumerate() {
        if let Some(name) = name(attribute) {
            let own = name_length(name) + 1;
            // Attributes share the text of their namespace, so memory does not
            // bound the sum: what does not fit is admitted in parts.
            length = if let Some(sum) = length.checked_add(own) {
                sum
            } else {
                charge_repeated(storage, length, comparisons)?;
                own
            };
            order.push(position)?;
        }
    }
    charge_repeated(storage, length, comparisons)?;
    order.sort_unstable_by(|&left, &right| {
        name(&attributes[left])
            .cmp(&name(&attributes[right]))
            .then(left.cmp(&right))
    });
    Ok(order)
}

/// The position of the first attribute whose `name` an earlier one has.
fn first_repeated<S: Storage>(
    storage: S,
    attributes: &[Attribute<S>],
    name: impl for<'n> Fn(&'n Attribute<S>) -> Option<AttributeName<'n>>,
) -> Result<Option<usize>, crate::xml::dom::ParseError> {
    if attributes.len() > PAIRED_ATTRIBUTES {
        let order = order_by_name(storage, attributes, &name)?;
        // The second of equal names is the first that repeats one.
        return Ok(order
            .windows(2)
            .filter(|pair| name(&attributes[pair[0]]) == name(&attributes[pair[1]]))
            .map(|pair| pair[1])
            .min());
    }
    for (position, attribute) in attributes.iter().enumerate().skip(1) {
        let Some(own) = name(attribute) else {
            continue;
        };
        for earlier in &attributes[..position] {
            let Some(earlier) = name(earlier) else {
                continue;
            };
            storage.charge(name_length(own) + name_length(earlier))?;
            if own == earlier {
                return Ok(Some(position));
            }
        }
    }
    Ok(None)
}

/// An attribute that a document type gives a value of its own.
struct DefaultedAttribute<S: Storage> {
    name: S::Text,
    value: S::Text,
}

fn declares_namespace(name: &str) -> bool {
    name == "xmlns" || name.starts_with("xmlns:")
}

/// Default maximum amplification factor for entity/attribute expansion.
///
/// libxml2 uses a factor of 5 — if the expanded output exceeds 5x the input
/// size due to default attribute application or entity expansion, the document
/// is rejected as a potential denial-of-service attack.
const DEFAULT_MAX_AMPLIFICATION: usize = 5;

/// Maximum nesting depth of general entity expansion in content.
///
/// Bounds the recursion when an entity's replacement text references other
/// entities (XML 1.0 §4.4 "Included"). Recursion is already rejected by the
/// DTD parser (WFC: No Recursion), so this is defense-in-depth for
/// resolver-provided external entities and stack safety.
const MAX_ENTITY_DEPTH: u32 = 32;

/// A parse into a tree `T`, with the limit counter that outlives a failed parse.
type Counted<T, S> = (Result<T, ParseError<S>>, Option<LimitCounter<S>>);
/// A parse into a tree `T` that enforced its limits, with the counter that
/// names a limit it stopped at.
pub(crate) type Limited<T, S> = (Result<T, ParseError<S>>, LimitCounter<S>);

/// Where a node's content lies in the source.
pub(crate) struct Span {
    pub(crate) range: Range<usize>,
    /// The node comes from an entity's replacement text: `range` is that of
    /// the outermost reference, which no edit may split.
    pub(crate) expanded: bool,
}

impl Span {
    fn source(range: Range<usize>) -> Self {
        Self {
            range,
            expanded: false,
        }
    }
}

/// An appended element, and the emptied attribute list its tree hands back.
pub(crate) type PushedElement<N, S> = (N, Option<<S as Storage>::Values<Attribute<S>>>);

/// An element whose end tag is still to come, and whether it declares
/// namespaces, whose scope ends with it.
type OpenElement<N> = (N, bool);

/// The tree a parse builds, node by node in document order.
pub(crate) trait Tree<S: NameStorage> {
    /// A node that takes children.
    type Node: Copy;
    /// The tree an entity's replacement text is read into.
    type Base: Tree<S, Node = Self::Node, Base = Self::Base>;
    /// Whether the tree keeps the DOCTYPE, with its serialized internal subset.
    const DOCTYPE: bool;

    fn root(&self) -> Self::Node;
    fn base(&mut self) -> &mut Self::Base;
    /// The range every node takes while the tree reads a replacement text.
    fn expansion(&self) -> Option<Range<usize>>;
    fn declaration(
        &mut self,
        version: S::Text,
        encoding: Option<S::Text>,
        standalone: Option<bool>,
    );
    /// Appends `kind` under `parent`. An element's span covers its start; the
    /// end follows in [`end_element`](Self::end_element).
    fn push(
        &mut self,
        parent: Self::Node,
        kind: NodeKind<S>,
        span: Span,
    ) -> Result<Self::Node, crate::xml::dom::ParseError>;
    /// Appends an element as [`push`](Self::push) does. A tree that moves the
    /// attributes into a list of its own returns the emptied one, which the
    /// parser fills for the next start tag.
    fn push_element(
        &mut self,
        parent: Self::Node,
        element: NodeKind<S>,
        span: Span,
    ) -> Result<PushedElement<Self::Node, S>, crate::xml::dom::ParseError> {
        Ok((self.push(parent, element, span)?, None))
    }
    /// The prefix and local name of an open element.
    fn element_name(&self, element: Self::Node) -> (Option<&str>, &str);
    /// Closes `element`, whose source ends at `end` unless it came from a
    /// replacement text.
    fn end_element(&mut self, element: Self::Node, end: Option<usize>);
    fn finish(&mut self, diagnostics: S::Values<ParseDiagnostic<S::FrozenText>>);
}

/// A tree reading an entity's replacement text: its nodes take the range of
/// the reference, and IDs inside it stay unregistered.
pub(crate) struct Expansion<'t, B> {
    tree: &'t mut B,
    range: Range<usize>,
}

impl<S: NameStorage, B: Tree<S, Base = B>> Tree<S> for Expansion<'_, B> {
    type Node = B::Node;
    type Base = B;
    const DOCTYPE: bool = B::DOCTYPE;

    fn root(&self) -> Self::Node {
        self.tree.root()
    }
    fn base(&mut self) -> &mut B {
        self.tree
    }
    fn expansion(&self) -> Option<Range<usize>> {
        Some(self.range.clone())
    }
    fn declaration(&mut self, _: S::Text, _: Option<S::Text>, _: Option<bool>) {}
    fn push(
        &mut self,
        parent: Self::Node,
        kind: NodeKind<S>,
        _: Span,
    ) -> Result<Self::Node, crate::xml::dom::ParseError> {
        self.tree.push(
            parent,
            kind,
            Span {
                range: self.range.clone(),
                expanded: true,
            },
        )
    }
    fn push_element(
        &mut self,
        parent: Self::Node,
        element: NodeKind<S>,
        _: Span,
    ) -> Result<PushedElement<Self::Node, S>, crate::xml::dom::ParseError> {
        self.tree.push_element(
            parent,
            element,
            Span {
                range: self.range.clone(),
                expanded: true,
            },
        )
    }
    fn element_name(&self, element: Self::Node) -> (Option<&str>, &str) {
        self.tree.element_name(element)
    }
    fn end_element(&mut self, element: Self::Node, _: Option<usize>) {
        self.tree.end_element(element, None);
    }
    fn finish(&mut self, _: S::Values<ParseDiagnostic<S::FrozenText>>) {}
}

impl<S: NameStorage> Tree<S> for Document<S> {
    type Node = NodeId;
    type Base = Self;
    const DOCTYPE: bool = true;

    fn root(&self) -> NodeId {
        Document::root(self)
    }
    fn base(&mut self) -> &mut Self {
        self
    }
    fn expansion(&self) -> Option<Range<usize>> {
        None
    }
    fn declaration(
        &mut self,
        version: S::Text,
        encoding: Option<S::Text>,
        standalone: Option<bool>,
    ) {
        self.version = Some(version);
        self.encoding = encoding;
        self.standalone = standalone;
    }
    fn push(
        &mut self,
        parent: NodeId,
        kind: NodeKind<S>,
        span: Span,
    ) -> Result<NodeId, crate::xml::dom::ParseError> {
        let element = matches!(kind, NodeKind::Element { .. });
        let node = self.try_create_node(kind)?;
        self.append_child(parent, node);
        // Auto-populate id_map for "id" attributes (enables element_by_id
        // and fast CSS #id selectors without requiring DTD validation).
        // A replacement text's IDs stay its own, as a grafted fragment's do.
        if element && !span.expanded {
            self.try_register_element_id(node)?;
        }
        Ok(node)
    }
    fn element_name(&self, element: NodeId) -> (Option<&str>, &str) {
        match &self.node(element).kind {
            NodeKind::Element { name, prefix, .. } => (prefix.as_deref(), name.as_ref()),
            _ => unreachable!("only an element is open"),
        }
    }
    fn end_element(&mut self, _: NodeId, _: Option<usize>) {}
    fn finish(&mut self, diagnostics: S::Values<ParseDiagnostic<S::FrozenText>>) {
        self.diagnostics = diagnostics;
    }
}

/// The core XML parser.
pub(crate) struct XmlParser<'a, S: NameStorage = Native, T: Tree<S> = Document<S>> {
    /// Shared low-level input state (position, peek, advance, name parsing, etc.).
    input: ParserInput<'a, S>,
    /// The tree being built.
    doc: T,
    /// Parser options.
    options: ParseOptions,
    /// Namespace resolver managing the scope stack.
    ns: NamespaceResolver<S>,
    /// Tokenized attribute names indexed by their element name; reads borrow
    /// both lookup keys.
    attr_types: S::Names<S::Text, S::Names<S::Text, ()>>,
    /// The attributes with a default or fixed value, keyed by element name.
    /// Declarations without a value are left out: every element of the name
    /// reads its list, and what a list adds to it is bounded.
    attr_defaults: S::Names<S::Text, S::Values<DefaultedAttribute<S>>>,
    storage: S,
    /// Total input size in bytes, used for amplification factor checking.
    input_size: usize,
    /// Running total of bytes added through default attribute expansion.
    expansion_size: usize,
    /// Current nesting depth of general entity expansion (0 = document level).
    entity_depth: u32,
    /// Whether the input is source text, whose line ends XML 1.0 section 2.11
    /// normalizes: the document or an external entity. An internal entity's
    /// replacement text is not: its literal line ends were normalized as its
    /// character references were expanded, and a CR a reference produced
    /// stays CR.
    source_line_ends: bool,
    /// The policy limits, when no pass before the parser enforced them.
    limits: Option<LimitCounter<S>>,
    /// An empty attribute list the tree handed back, for the next start tag.
    attributes: Option<S::Values<Attribute<S>>>,
}

impl<'a> XmlParser<'a> {
    pub fn new(input: &'a str, options: &ParseOptions) -> Result<Self, ParseError> {
        let mut parser = Self::with_storage(input, options, Native)?;
        parser
            .input
            .set_entity_resolver(options.entity_resolver.clone());
        Ok(parser)
    }
}

impl<'a, T: Tree<Native>> XmlParser<'a, Native, T> {
    /// A parser that builds `tree` and resolves external entities through
    /// the resolver of `options`.
    pub(crate) fn with_native_tree(
        input: &'a str,
        options: &ParseOptions,
        tree: T,
    ) -> Result<Self, ParseError> {
        let mut parser = Self::with_tree(input, options, Native, tree)?;
        parser
            .input
            .set_entity_resolver(options.entity_resolver.clone());
        Ok(parser)
    }
}

impl<'a, S: NameStorage> XmlParser<'a, S> {
    pub(crate) fn with_storage(
        input: &'a str,
        options: &ParseOptions,
        storage: S,
    ) -> Result<Self, ParseError<S>> {
        let document =
            Document::try_with_storage(super::initial_node_capacity(input.len()), storage)?;
        Self::with_tree(input, options, storage, document)
    }
}

impl<'a, S: NameStorage, T: Tree<S>> XmlParser<'a, S, T> {
    /// A parser that builds `tree` from `input`.
    pub(crate) fn with_tree(
        input: &'a str,
        options: &ParseOptions,
        storage: S,
        tree: T,
    ) -> Result<Self, ParseError<S>> {
        let mut pi = ParserInput::with_storage(input, storage)?;
        pi.set_recover(options.recover);
        pi.set_max_depth(options.max_depth);
        pi.set_max_name_length(options.max_name_length);
        pi.set_max_entity_expansions(options.max_entity_expansions);

        Ok(Self {
            input: pi,
            doc: tree,
            options: options.clone(),
            ns: NamespaceResolver::with_storage(storage)?,
            attr_types: storage.names(),
            attr_defaults: storage.names(),
            storage,
            input_size: input.len(),
            expansion_size: 0,
            entity_depth: 0,
            source_line_ends: true,
            limits: None,
            attributes: None,
        })
    }

    /// Main parse entry point. Parses the entire document.
    pub fn parse(self) -> Result<T, ParseError<S>> {
        self.parse_tree().0
    }

    /// Parses a document without a DOCTYPE, refusing it at the first of
    /// `limits` it passes before allocating the node that passes it.
    ///
    /// # Errors
    /// Returns a resource refusal when the counter cannot be set up; the
    /// parse's own outcome is the first member of the result.
    pub(crate) fn parse_enforcing_limits(
        mut self,
        limits: ParseLimits,
    ) -> Result<Limited<T, S>, ParseError<S>> {
        self.limits = Some(LimitCounter::new(limits, self.storage)?);
        let (parsed, counter) = self.parse_tree();
        Ok((parsed, counter.expect("limits were enabled above")))
    }

    /// Report a construct to the limit counter, if the parse enforces limits.
    fn limit(
        &mut self,
        report: impl FnOnce(&mut LimitCounter<S>) -> Result<(), crate::xml::dom::ParseError>,
    ) -> Result<(), ParseError<S>> {
        if let Some(limits) = &mut self.limits {
            report(limits)?;
        }
        Ok(())
    }

    /// The parse, and the limit counter, which outlives a failed parse.
    fn parse_tree(mut self) -> Counted<T, S> {
        let parsed = self.parse_document();
        let limits = self.limits.take();
        let finished = parsed.map(|()| {
            // Sync diagnostics from input to document before returning.
            self.doc.finish(self.input.diagnostics);
            // Parsing is complete and the parser is consumed. Moving the tree
            // avoids allocating a replacement on return.
            self.doc
        });
        (finished, limits)
    }

    fn parse_document(&mut self) -> Result<(), ParseError<S>> {
        self.parse_document_start(false)?;

        // Parse prolog content (comments, PIs, whitespace before root element)
        self.parse_misc(self.doc.root())?;

        // Parse optional DOCTYPE declaration
        // The keyword is case-sensitive (XML 1.0 production 28): `<!doctype`
        // is not a DOCTYPE but a malformed root element.
        if self.input.looking_at(b"<!DOCTYPE") {
            self.parse_doctype(self.doc.root())?;
            self.parse_misc(self.doc.root())?; // more misc after doctype
        }

        // Parse root element (required by XML 1.0 §2.1)
        if self.at_start_tag() {
            self.parse_element(self.doc.root())?;
        } else if self.options.recover {
            self.input
                .push_diagnostic(ErrorSeverity::Error, "missing root element")?;
        } else {
            return Err(self.input.fatal("missing root element"));
        }

        // Parse trailing content (comments, PIs after root element)
        self.parse_misc(self.doc.root())?;

        self.input.skip_whitespace()?;
        if !self.input.at_end() && !self.options.recover {
            return Err(self.input.fatal("content after document element"));
        }
        Ok(())
    }

    /// Parses an optional XML declaration, which must be at the very start of
    /// the document (XML 1.0 §2.8), `after_space` when white space was read
    /// before. Returns whether only white space has been read so far.
    fn parse_document_start(&mut self, after_space: bool) -> Result<bool, ParseError<S>> {
        if !after_space && self.at_xml_declaration() {
            self.parse_xml_declaration()?;
            // Skip whitespace immediately after the XML declaration — the
            // serializer always emits its own newline after the declaration.
            self.input.skip_whitespace()?;
            return Ok(false);
        }
        // Leading whitespace before a non-declaration is tolerated, but
        // whitespace that hides an XML declaration is an error.
        let after_space = self.input.skip_whitespace()? || after_space;
        if after_space && self.at_xml_declaration() {
            return Err(self
                .input
                .fatal("XML declaration must be at the start of the document"));
        }
        Ok(after_space && self.input.at_end())
    }

    // --- XML Declaration ---
    // See XML 1.0 §2.8: [23] XMLDecl

    /// Whether `<?xml` and white space are next: any of the four characters of
    /// production 3, so a longer name such as `<?xml-stylesheet` is a PI.
    fn at_xml_declaration(&self) -> bool {
        self.input.looking_at(b"<?xml")
            && matches!(self.input.peek_at(5), Some(b' ' | b'\t' | b'\r' | b'\n'))
    }

    fn parse_xml_declaration(&mut self) -> Result<(), ParseError<S>> {
        let decl = parse_xml_decl(&mut self.input)?;
        // XML 1.0 §2.8 allows a later 1.x only to a processor implementing that
        // version's character model. This parser implements XML 1.0.
        if decl.version != "1.0" {
            return Err(self.input.fatal("unsupported XML version"));
        }
        let version = self.storage.text(decl.version)?;
        let encoding = self.storage.optional_text(decl.encoding)?;
        self.doc.declaration(version, encoding, decl.standalone);
        Ok(())
    }

    // --- Misc (comments, PIs, whitespace) ---

    fn parse_misc(&mut self, parent: T::Node) -> Result<(), ParseError<S>> {
        while self.parse_misc_item(parent)? {}
        Ok(())
    }

    /// Parses white space and the comment or PI after it; `false` when none
    /// follows.
    fn parse_misc_item(&mut self, parent: T::Node) -> Result<bool, ParseError<S>> {
        // Preserve document-level whitespace as text nodes (matches libxml2).
        // libxml2 normalizes prolog/epilog whitespace to a single `\n`
        // regardless of how many blank lines appear in the source.
        let start = self.input.pos();
        let ws = self.input.consume_whitespace()?;
        if !ws.is_empty() {
            if let Some(limits) = &mut self.limits {
                limits.markup();
            }
            let content = self.storage.text("\n")?;
            self.doc.push(
                parent,
                NodeKind::Text { content },
                Span::source(start..self.input.pos()),
            )?;
        }
        if self.input.looking_at(b"<!--") {
            self.parse_comment(parent)?;
        } else if self.input.looking_at(b"<?") {
            self.parse_processing_instruction(parent)?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// Whether a start tag is next, and not a declaration or a PI.
    fn at_start_tag(&self) -> bool {
        self.input.peek() == Some(b'<')
            && self
                .input
                .peek_at(1)
                .is_some_and(|b| b != b'!' && b != b'?')
    }

    // --- DOCTYPE Declaration ---
    // See XML 1.0 §2.8: [28] doctypedecl

    fn scan_internal_subset(&mut self) -> Result<&'a str, ParseError<S>> {
        self.input.advance(1)?;
        let start = self.input.pos();
        // Quoted values and comments do not contribute bracket delimiters.
        let mut depth: u32 = 1;
        while !self.input.at_end() && depth > 0 {
            if self.input.looking_at(b"<!--") {
                self.input.advance(4)?;
                while !self.input.at_end() && !self.input.looking_at(b"-->") {
                    self.input.advance(1)?;
                }
                if !self.input.at_end() {
                    self.input.advance(3)?;
                }
            } else if let Some(quote @ (b'"' | b'\'')) = self.input.peek() {
                self.input.advance(1)?;
                while !self.input.at_end() && self.input.peek() != Some(quote) {
                    self.input.advance(1)?;
                }
                if !self.input.at_end() {
                    self.input.advance(1)?;
                }
            } else if self.input.peek() == Some(b'[') {
                depth += 1;
                self.input.advance(1)?;
            } else if self.input.peek() == Some(b']') {
                depth -= 1;
                self.input.advance(1)?;
            } else {
                self.input.advance(1)?;
            }
        }
        if depth > 0 {
            return Err(self
                .input
                .fatal("unexpected end of input in internal subset"));
        }
        let end = self.input.pos() - 1;
        core::str::from_utf8(self.input.slice(start, end))
            .map_err(|_| self.input.fatal("invalid UTF-8 in internal subset"))
    }

    /// Keeps what start tags need of the declared attributes: which values are
    /// normalized further (XML 1.0 section 3.3.3), and the defaults.
    fn index_attributes(
        &mut self,
        declared: &S::Names<S::Text, S::Values<AttributeDecl<S>>>,
    ) -> Result<(), ParseError<S>> {
        for (element_name, attributes) in declared.entries(self.storage)? {
            let mut tokenized = self.storage.names();
            let mut defaults = self.storage.values(0)?;
            for attribute in &**attributes {
                self.storage.charge(1)?;
                let name = &attribute.attribute_name;
                if let AttributeDefault::Fixed(value) | AttributeDefault::Default(value) =
                    &attribute.default
                {
                    defaults.push(DefaultedAttribute {
                        name: self.storage.text(name)?,
                        value: self.storage.text(value)?,
                    })?;
                }
                if !matches!(attribute.attribute_type, AttributeType::CData) {
                    tokenized.insert(self.storage.text(name)?, ())?;
                }
            }
            if tokenized.len() != 0 {
                self.attr_types
                    .insert(self.storage.text(element_name.as_ref())?, tokenized)?;
            }
            if !defaults.is_empty() {
                self.attr_defaults
                    .insert(self.storage.text(element_name.as_ref())?, defaults)?;
            }
        }
        Ok(())
    }

    fn parse_doctype(&mut self, parent: T::Node) -> Result<(), ParseError<S>> {
        // Consume <!DOCTYPE, which the caller has matched
        let start = self.input.pos();
        self.input.expect_str(b"<!DOCTYPE")?;
        self.input.skip_whitespace_required()?;

        // Read the root element name
        let name = self.input.parse_name()?;

        self.input.skip_whitespace()?;

        // Check for external ID: SYSTEM or PUBLIC
        let mut system_id = None;
        let mut public_id = None;

        if self.input.looking_at(b"SYSTEM") {
            self.input.expect_str(b"SYSTEM")?;
            self.input.skip_whitespace_required()?;
            system_id = Some(self.input.parse_quoted_value()?);
            self.input.skip_whitespace()?;
        } else if self.input.looking_at(b"PUBLIC") {
            self.input.expect_str(b"PUBLIC")?;
            self.input.skip_whitespace_required()?;
            let pid = self.input.parse_quoted_value()?;
            // Validate public ID characters per XML 1.0 §2.3 [13].
            self.input.validate_pubid(pid)?;
            public_id = Some(pid);
            self.input.skip_whitespace_required()?;
            system_id = Some(self.input.parse_quoted_value()?);
            self.input.skip_whitespace()?;
        }

        // Flag whether there's an external DTD subset. Per XML 1.0 §4.1 WFC:
        // Entity Declared, undeclared entities are not WF errors when the
        // document references an unread external DTD subset.
        if system_id.is_some() || public_id.is_some() {
            self.input.has_external_dtd = true;
        }

        // Parse optional internal subset: [ ... ]
        let mut internal_subset = None;
        if self.input.peek() == Some(b'[') {
            let subset_text = self.scan_internal_subset()?;

            {
                // Detect parameter entity references in the internal subset.
                // Per XML 1.0 §4.1 WFC: Entity Declared, their presence
                // means undeclared general entities are not WF errors.
                self.storage.charge(subset_text.len())?;
                if subset_text.contains('%') {
                    self.input.has_pe_references = true;
                }

                match parse_dtd_in(subset_text, self.storage) {
                    Ok(dtd) => {
                        // Serialize while the ordered declarations are intact,
                        // then move runtime tables instead of cloning payloads.
                        if T::DOCTYPE {
                            let serialized = serialize_dtd_in(&dtd, self.storage)?;
                            if !serialized.is_empty() {
                                internal_subset = Some(serialized);
                            }
                        }
                        // Runtime resolution uses the declaration table's
                        // exact owning layout: no second table or rehash.
                        self.input.entity_map = dtd.entities;
                        self.index_attributes(&dtd.attributes)?;
                    }
                    Err(e) => {
                        if matches!(e, ParseError::<S>::Resource(_)) {
                            return Err(e);
                        }
                        let message = e.message().expect("resource refusal returned above");
                        if self.options.recover {
                            self.input.push_diagnostic(
                                ErrorSeverity::Warning,
                                format_args!("error parsing DTD internal subset: {message}"),
                            )?;
                        } else {
                            return Err(self
                                .input
                                .fatal(format_args!("error in DTD internal subset: {message}")));
                        }
                    }
                }
            }

            self.input.skip_whitespace()?;
        }

        self.input.expect_byte(b'>')?;

        if T::DOCTYPE {
            let doctype = NodeKind::DocumentType {
                name: self.storage.text(name)?,
                system_id: self.storage.optional_text(system_id)?,
                public_id: self.storage.optional_text(public_id)?,
                internal_subset,
            };
            self.doc
                .push(parent, doctype, Span::source(start..self.input.pos()))?;
        }
        Ok(())
    }

    // --- Elements ---
    // See XML 1.0 §3.1: [40] STag, [42] ETag, [44] EmptyElemTag

    fn parse_element(&mut self, parent: T::Node) -> Result<T::Node, ParseError<S>> {
        let (root, open) = self.parse_element_start(parent)?;
        let mut pending = self.storage.values(0)?;
        if let Some(scope) = open {
            pending.push((root, scope))?;
        }
        while let Some(&innermost) = pending.last() {
            self.parse_content_item(innermost, &mut pending)?;
        }
        Ok(root)
    }

    /// Parses the next construct in the content of the innermost of the
    /// `pending` elements: one markup construct, or character data up to the
    /// next one. An element it opens joins them, one it closes leaves them.
    #[inline]
    fn parse_content_item(
        &mut self,
        (element, scope): OpenElement<T::Node>,
        pending: &mut S::Values<OpenElement<T::Node>>,
    ) -> Result<(), ParseError<S>> {
        self.storage.charge(1)?;
        if self.input.looking_at(b"</") {
            self.parse_element_end(element, scope)?;
            pending.pop();
        } else if self.input.at_end() {
            return Err(self
                .input
                .fatal("unexpected end of input in element content"));
        } else if self.input.looking_at(b"<![CDATA[") {
            self.parse_cdata(element)?;
        } else if self.input.looking_at(b"<!--") {
            self.parse_comment(element)?;
        } else if self.input.looking_at(b"<?") {
            self.parse_processing_instruction(element)?;
        } else if self.input.peek() == Some(b'<') {
            let (child, open) = self.parse_element_start(element)?;
            if let Some(scope) = open {
                pending.push((child, scope))?;
            }
        } else {
            self.parse_char_data(element)?;
        }
        Ok(())
    }

    fn check_attribute_spellings(
        &mut self,
        attributes: &[Attribute<S>],
    ) -> Result<(), ParseError<S>> {
        // XML 1.0 §3.1 WFC: Unique Att Spec; retain the first diagnostic.
        let Some(repeated) = first_repeated(self.storage, attributes, |a| Some(spelling(a)))?
        else {
            return Ok(());
        };
        let full_name = QualifiedName {
            prefix: attributes[repeated].prefix.as_deref(),
            local: &attributes[repeated].name,
        };
        self.recoverable_error(format_args!("duplicate attribute: '{full_name}'"))
    }

    fn apply_attribute_defaults(
        &mut self,
        name: &str,
        attributes: &mut S::Values<Attribute<S>>,
    ) -> Result<(), ParseError<S>> {
        // XML 1.0 §3.3.2 requires both FIXED and ordinary defaults when absent.
        // Namespace declarations retain their existing leading insertion order.
        if self.attr_defaults.len() == 0 {
            return Ok(());
        }
        let Some(defaults) = self.attr_defaults.get(name, self.storage)? else {
            return Ok(());
        };
        let written = attributes.len();
        let order = if written > PAIRED_ATTRIBUTES && defaults.len() > PAIRED_ATTRIBUTES {
            Some(order_by_name(self.storage, attributes, |a| {
                Some(spelling(a))
            })?)
        } else {
            None
        };
        // Everything is appended, so the written attributes keep their
        // positions; the declarations then move to the front together.
        let mut declarations_end = written;
        for of_namespaces in [true, false] {
            for default in &**defaults {
                self.storage.charge(1)?;
                if declares_namespace(&default.name) != of_namespaces {
                    continue;
                }
                let (prefix, local) = split_name(&default.name);
                let wanted = (local, prefix);
                // A list names an attribute once, so only the written ones
                // can be equal.
                let present = if let Some(order) = &order {
                    charge_repeated(self.storage, name_length(wanted) + 1, search_depth(written))?;
                    order
                        .binary_search_by(|&position| spelling(&attributes[position]).cmp(&wanted))
                        .is_ok()
                } else {
                    let mut present = false;
                    for attribute in &attributes[..written] {
                        self.storage.charge(attribute.name.len() + local.len())?;
                        if spelling(attribute) == wanted {
                            present = true;
                            break;
                        }
                    }
                    present
                };
                if present {
                    continue;
                }
                self.expansion_size += default.name.len() + default.value.len();
                attributes.push(Attribute {
                    name: self.storage.text(local)?,
                    value: self.storage.text(&default.value)?,
                    prefix: self.storage.optional_text(prefix)?,
                    namespace: None,
                    raw_value: None,
                })?;
            }
            if of_namespaces {
                declarations_end = attributes.len();
            }
        }
        if declarations_end > written {
            self.storage.charge(declarations_end)?;
            attributes[..declarations_end].rotate_right(declarations_end - written);
        }
        if self.expansion_size > self.input_size.saturating_mul(DEFAULT_MAX_AMPLIFICATION) {
            return Err(self
                .input
                .fatal("maximum entity amplification factor exceeded"));
        }
        Ok(())
    }

    fn check_element_qname(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
    ) -> Result<(), ParseError<S>> {
        if prefix.is_some() && local_name.contains(':') {
            let msg = "QName contains multiple colons";
            if self.options.recover {
                self.input.push_diagnostic(ErrorSeverity::Error, msg)?;
            } else {
                return Err(self.input.fatal(msg));
            }
        }
        // Namespaces in XML 1.0 §3 reserves xmlns for attribute declarations.
        if prefix == Some("xmlns") {
            if self.options.recover {
                self.input.push_diagnostic(
                    ErrorSeverity::Error,
                    "elements must not have the prefix 'xmlns'",
                )?;
            } else {
                return Err(self
                    .input
                    .fatal("elements must not have the prefix 'xmlns'"));
            }
        }
        Ok(())
    }

    fn resolve_attribute_namespaces(
        &mut self,
        attributes: &mut [Attribute<S>],
    ) -> Result<bool, ParseError<S>> {
        let has_prefixed_attrs = !attributes.is_empty()
            && attributes
                .iter()
                .any(|a| a.prefix.is_some() && a.prefix.as_deref() != Some("xmlns"));
        if has_prefixed_attrs {
            for attr in attributes {
                if let Some(pfx) = &attr.prefix {
                    if pfx.as_ref() == "xmlns" {
                        continue;
                    }
                    let resolved = self.ns.resolve(Some(pfx.as_ref()))?.cloned();
                    if pfx.as_ref() != "xml" && resolved.is_none() {
                        if self.options.recover {
                            self.input.push_diagnostic(
                                ErrorSeverity::Error,
                                format_args!("unbound namespace prefix '{pfx}' on attribute"),
                            )?;
                        } else {
                            return Err(self.input.fatal(format_args!(
                                "unbound namespace prefix '{pfx}' on attribute"
                            )));
                        }
                    }
                    attr.namespace = resolved;
                }
            }
        }
        Ok(has_prefixed_attrs)
    }

    fn check_expanded_attributes(
        &mut self,
        attributes: &[Attribute<S>],
    ) -> Result<(), ParseError<S>> {
        // Namespaces in XML 1.0 §6.3 compares expanded, not lexical, names.
        let repeated = first_repeated(self.storage, attributes, expanded_name)?;
        let Some((name, Some(namespace))) =
            repeated.and_then(|repeated| expanded_name(&attributes[repeated]))
        else {
            return Ok(());
        };
        self.recoverable_error(format_args!(
            "namespace-aware duplicate attribute: '{{{namespace}}}:{name}'"
        ))
    }

    fn recoverable_error(&mut self, message: impl core::fmt::Display) -> Result<(), ParseError<S>> {
        if self.options.recover {
            self.input.push_diagnostic(ErrorSeverity::Error, message)
        } else {
            Err(self.input.fatal(message))
        }
    }

    fn bind_prefixed_declaration(
        &mut self,
        name: &str,
        attr: &Attribute<S>,
        index: usize,
        stripped: &mut S::Values<usize>,
    ) -> Result<(), ParseError<S>> {
        let declared_prefix = &attr.name;
        if declared_prefix.is_empty() {
            self.recoverable_error("namespace prefix must not be empty (invalid QName 'xmlns:')")?;
            return Ok(());
        }
        if declared_prefix.contains(':') {
            self.recoverable_error("QName contains multiple colons")?;
        }
        // XML 1.0 §3.3.3 applies declared non-CDATA normalization to the URI too.
        let ns_value = if self.attr_types.len() == 0 {
            self.storage.shared_text(&attr.value)?
        } else {
            let attr_qname = self
                .storage
                .formatted(format_args!("xmlns:{declared_prefix}"))?;
            let normalized = self.normalize_attr_value_by_type(name, &attr_qname, &attr.value)?;
            self.storage.share(normalized)?
        };
        if ns_value.is_empty() {
            self.recoverable_error(format_args!(
                "namespace prefix '{declared_prefix}' cannot be undeclared in XML 1.0"
            ))?;
        }
        if declared_prefix.as_ref() == "xmlns" {
            self.recoverable_error("the 'xmlns' prefix must not be declared")?;
        }
        if declared_prefix.as_ref() == "xml" && ns_value.as_ref() != XML_NAMESPACE {
            self.recoverable_error("the 'xml' prefix must be bound to the XML namespace")?;
            // Recovery removes only this invalid rebinding, after duplicate checks.
            stripped.push(index)?;
            return Ok(());
        }
        if declared_prefix.as_ref() != "xml" && ns_value.as_ref() == XML_NAMESPACE {
            self.recoverable_error("only the 'xml' prefix may be bound to the XML namespace")?;
        }
        if ns_value.as_ref() == XMLNS_NAMESPACE {
            self.recoverable_error("the xmlns namespace must not be bound to any prefix")?;
        }
        self.ns
            .bind(Some(self.storage.text(&attr.name)?), ns_value)?;
        Ok(())
    }

    fn bind_default_declaration(
        &mut self,
        name: &str,
        attr: &Attribute<S>,
    ) -> Result<(), ParseError<S>> {
        let ns_value = if self.attr_types.len() == 0 {
            self.storage.shared_text(&attr.value)?
        } else {
            let normalized = self.normalize_attr_value_by_type(name, "xmlns", &attr.value)?;
            self.storage.share(normalized)?
        };
        if ns_value.as_ref() == XML_NAMESPACE {
            self.recoverable_error(
                "the xml namespace must not be declared as the default namespace",
            )?;
        }
        if ns_value.as_ref() == XMLNS_NAMESPACE {
            self.recoverable_error(
                "the xmlns namespace must not be declared as the default namespace",
            )?;
        }
        self.ns.bind(None, ns_value)?;
        Ok(())
    }

    fn bind_attribute_declarations(
        &mut self,
        name: &str,
        attributes: &[Attribute<S>],
        has_ns_decls: bool,
        stripped: &mut S::Values<usize>,
    ) -> Result<(), ParseError<S>> {
        for (index, attr) in attributes.iter().enumerate() {
            if has_ns_decls && attr.prefix.as_deref() == Some("xmlns") {
                self.bind_prefixed_declaration(name, attr, index, stripped)?;
            } else if has_ns_decls && attr.prefix.is_none() && attr.name.as_ref() == "xmlns" {
                self.bind_default_declaration(name, attr)?;
            } else if attr.prefix.is_some() && attr.name.contains(':') {
                self.recoverable_error("QName contains multiple colons")?;
            }
        }
        Ok(())
    }

    fn parse_element_start(
        &mut self,
        parent: T::Node,
    ) -> Result<(T::Node, Option<bool>), ParseError<S>> {
        let start = self.input.pos();
        self.input.expect_byte(b'<')?;
        let name = self.input.parse_name()?;
        let mut attributes = match self.attributes.take() {
            Some(attributes) => attributes,
            None => self.storage.values(0)?,
        };
        debug_assert!(attributes.is_empty());

        // Parse attributes
        loop {
            let had_ws = self.input.skip_whitespace()?;
            if self.input.peek() == Some(b'>') || self.input.looking_at(b"/>") {
                break;
            }
            if !had_ws {
                return Err(self.input.fatal("whitespace required between attributes"));
            }
            let attr = self.parse_attribute()?;
            attributes.push(attr)?;
        }

        // The tag is read; it is refused for a limit before it is checked
        // or allocated, as a pass before the parser refused it.
        let empty = self.input.looking_at(b"/>");
        self.limit(|limits| {
            limits.start_element(
                attributes.iter().filter_map(|attribute| {
                    let prefix = match attribute.prefix.as_deref() {
                        Some("xmlns") => attribute.name.as_ref(),
                        None if attribute.name.as_ref() == "xmlns" => "",
                        _ => return None,
                    };
                    Some((prefix, attribute.value.is_empty()))
                }),
                empty,
            )
        })?;
        // The absolute nesting ceilings follow the policy's own depth limit,
        // which may equal them and is the refusal a document reports.
        self.input.increment_depth()?;

        self.check_attribute_spellings(&attributes)?;
        self.apply_attribute_defaults(name, &mut attributes)?;

        // --- Namespace processing (Namespaces in XML 1.0 section 3) ---

        // Check for namespace declarations to skip namespace scope push/pop
        // when not needed. Skip the scan entirely when there are no attributes.
        let has_ns_decls = !attributes.is_empty()
            && attributes.iter().any(|a| {
                a.prefix.as_deref() == Some("xmlns")
                    || (a.prefix.is_none() && a.name.as_ref() == "xmlns")
            });
        if has_ns_decls {
            self.ns.push_scope()?;
        }

        // Split into prefix and local name for namespace processing.
        let (prefix, local_name) = split_name(name);

        self.check_element_qname(prefix, local_name)?;

        // Scan attributes for namespace declarations and bind them,
        // with validation of namespace constraints.
        // In recovery mode, some invalid attributes may be stripped.
        let mut strip_attr_indices = self.storage.values(0)?;
        self.bind_attribute_declarations(name, &attributes, has_ns_decls, &mut strip_attr_indices)?;

        // Resolve the element's namespace URI from its prefix.
        let elem_ns = self.ns.resolve(prefix)?.cloned();

        // Check for unbound element prefix.
        if let Some(pfx) = prefix
            && pfx != "xml"
            && elem_ns.is_none()
        {
            if self.options.recover {
                self.input.push_diagnostic(
                    ErrorSeverity::Error,
                    format_args!("unbound namespace prefix '{pfx}'"),
                )?;
            } else {
                return Err(self
                    .input
                    .fatal(format_args!("unbound namespace prefix '{pfx}'")));
            }
        }

        if self.resolve_attribute_namespaces(&mut attributes)? {
            self.check_expanded_attributes(&attributes)?;
        }

        // Remove stripped attributes (e.g., invalid xmlns:xml rebindings).
        if !strip_attr_indices.is_empty() {
            // Remove in reverse order to preserve indices.
            for &idx in strip_attr_indices.iter().rev() {
                self.storage.charge(attributes.len() - idx)?;
                attributes[idx..].rotate_left(1);
                attributes.pop();
            }
        }

        // The lexical QName remains borrowed through validation. Copy only
        // the parts actually owned by the completed element node.
        let (elem_prefix, elem_local) = split_name(name);
        let elem_prefix_owned = self.storage.optional_text(elem_prefix)?;
        let elem_local_owned = self.storage.text(elem_local)?;
        let (elem_id, reusable) = self.doc.push_element(
            parent,
            NodeKind::Element {
                name: elem_local_owned,
                prefix: elem_prefix_owned,
                namespace: elem_ns,
                attributes,
            },
            Span::source(start..start),
        )?;
        self.attributes = reusable;

        // Empty element tag <foo/>
        if self.input.looking_at(b"/>") {
            self.input.advance(2)?;
            self.doc.end_element(elem_id, Some(self.input.pos()));
            if has_ns_decls {
                self.ns.pop_scope()?;
            }
            self.input.decrement_depth();
            return Ok((elem_id, None));
        }

        // Start tag close >
        self.input.expect_byte(b'>')?;

        Ok((elem_id, Some(has_ns_decls)))
    }

    fn parse_element_end(
        &mut self,
        elem_id: T::Node,
        has_ns_decls: bool,
    ) -> Result<(), ParseError<S>> {
        // Match the end tag against the node's retained parts without
        // formatting or allocating another qualified name.
        self.input.expect_str(b"</")?;
        let (match_prefix, match_local) = self.doc.element_name(elem_id);
        if let Some(end_name) = self.input.parse_name_eq_parts(match_prefix, match_local)? {
            let expected = QualifiedName {
                prefix: match_prefix,
                local: match_local,
            };
            if self.options.recover {
                self.input.push_diagnostic(
                    ErrorSeverity::Error,
                    format_args!("mismatched end tag: expected </{expected}>, found </{end_name}>"),
                )?;
            } else {
                return Err(self.input.fatal(format_args!(
                    "mismatched end tag: expected </{expected}>, found </{end_name}>"
                )));
            }
        }
        self.input.skip_whitespace()?;
        self.input.expect_byte(b'>')?;
        self.doc.end_element(elem_id, Some(self.input.pos()));
        self.limit(LimitCounter::end_element)?;

        // Pop the namespace scope when leaving this element (only if we pushed).
        if has_ns_decls {
            self.ns.pop_scope()?;
        }
        self.input.decrement_depth();

        Ok(())
    }

    /// Normalizes an attribute value based on its DTD-declared type.
    ///
    /// For non-CDATA types (e.g., NMTOKEN, ID, IDREF), collapses whitespace:
    /// trim leading/trailing whitespace, reduce internal whitespace sequences
    /// to single spaces (XML 1.0 §3.3.3).
    fn normalize_attr_value_by_type(
        &self,
        element_name: &str,
        attr_name: &str,
        value: &str,
    ) -> Result<S::Text, ParseError<S>> {
        let mut normalized = self.storage.text(value)?;
        if let Some(attributes) = self.attr_types.get(element_name, self.storage)?
            && attributes.get(attr_name, self.storage)?.is_some()
        {
            // XML 1.0 Fifth Edition §3.3.3: after character-reference and
            // literal-whitespace processing, only space (#x20) is collapsed.
            // Unicode whitespace and referenced tabs are not spaces.
            // https://www.w3.org/TR/2008/REC-xml-20081126/#AVNormalize
            self.storage.normalize_id(&mut normalized)?;
        }
        Ok(normalized)
    }

    // --- Character Data ---
    // See XML 1.0 §2.4: [14] CharData

    fn parse_char_data(&mut self, parent: T::Node) -> Result<(), ParseError<S>> {
        self.limit(LimitCounter::character_data)?;
        let mut source_start = self.input.pos();
        let mut text = self.storage.text("")?;

        while !self.input.at_end() {
            // Bulk scan: find the next `<`, `&`, or `]]>` boundary and
            // consume all safe bytes in one go.
            let safe_len = self.input.scan_char_data()?;
            if safe_len > 0 {
                let start = self.input.pos();
                let chunk = self
                    .input
                    .text(start, start + safe_len)
                    .ok_or_else(|| self.input.fatal("invalid UTF-8 in character data"))?;
                // Fast byte-level pre-check for invalid XML chars (0x7F,
                // U+FFFE, U+FFFF). Skips the expensive char-by-char
                // validation for the 99.9% of chunks that are clean.
                self.storage.charge(chunk.len())?;
                let bad_char = if may_contain_invalid_xml_chars(chunk.as_bytes()) {
                    self.storage.charge(chunk.len())?;
                    find_invalid_xml_char(chunk)
                } else {
                    None
                };
                // Source text normalizes its line ends (XML 1.0 §2.11); an
                // internal entity's replacement text is kept as expanded.
                if self.source_line_ends {
                    self.storage.append_line_normalized(&mut text, chunk)?;
                } else {
                    self.storage.charge(chunk.len())?;
                    self.storage.append(&mut text, chunk)?;
                }
                // chunk borrow released — safe to mutably borrow self.input
                self.input.advance_counting_lines(safe_len)?;
                if let Some(bad) = bad_char {
                    if self.options.recover {
                        self.input.push_diagnostic(
                            ErrorSeverity::Error,
                            format_args!("invalid XML character: U+{:04X}", bad as u32),
                        )?;
                    } else {
                        return Err(self
                            .input
                            .fatal(format_args!("invalid XML character: U+{:04X}", bad as u32)));
                    }
                }
                continue;
            }

            if self.input.peek() == Some(b'<') {
                break;
            }

            // XML 1.0 §2.4: "]]>" is forbidden in character data
            if self.input.looking_at(b"]]>") {
                if self.options.recover {
                    self.input.push_diagnostic(
                        ErrorSeverity::Error,
                        "']]>' not allowed in character data",
                    )?;
                    self.storage.append(&mut text, "]]>")?;
                    self.input.advance(3)?;
                    continue;
                }
                return Err(self.input.fatal("']]>' not allowed in character data"));
            }

            if self.input.peek() == Some(b'&') {
                // A named general entity reference in content (not a char ref,
                // not a builtin) is included per XML 1.0 §4.4: an EntityRef
                // node is created and the entity's replacement text is parsed
                // as content, attached as children of the EntityRef node.
                // Skip the peek for builtins at byte level to avoid String allocation.
                if self.input.peek_at(1) != Some(b'#') && !self.is_looking_at_builtin_entity_ref() {
                    // Flush accumulated text before the entity ref
                    if !text.is_empty() {
                        let empty = self.storage.text("")?;
                        let content = core::mem::replace(&mut text, empty);
                        self.doc.push(
                            parent,
                            NodeKind::Text { content },
                            Span::source(source_start..self.input.pos()),
                        )?;
                    }
                    self.parse_entity_ref_in_content(parent)?;
                    source_start = self.input.pos();
                    continue;
                }
                self.input.parse_reference_into(&mut text)?;
            } else {
                let ch = self.input.next_char()?;
                self.storage
                    .append(&mut text, ch.encode_utf8(&mut [0; 4]))?;
            }
        }

        if !text.is_empty() {
            // Strip blank text nodes if configured
            if self.options.no_blanks {
                self.storage.charge(text.len())?;
                if text.chars().all(char::is_whitespace) {
                    return Ok(());
                }
            }
            self.doc.push(
                parent,
                NodeKind::Text { content: text },
                Span::source(source_start..self.input.pos()),
            )?;
        }

        Ok(())
    }

    /// Parses a general entity reference (`&name;`) appearing in element
    /// content per XML 1.0 §4.4 ("Included").
    ///
    /// Creates an `EntityRef` node under `parent`, then parses the entity's
    /// replacement text (XML 1.0 §4.5: character references expanded at
    /// declaration time) as content, attaching the resulting nodes as
    /// children of the `EntityRef` node.
    fn parse_entity_ref_in_content(&mut self, parent: T::Node) -> Result<(), ParseError<S>> {
        // Consume `&name;`
        let start = self.input.pos();
        self.input.advance(1)?; // '&'
        let name = self.input.parse_name()?;
        self.input.expect_byte(b';')?;

        // Resolve the replacement text (XML 1.0 §4.5). Only a declared entity
        // substitutes anything, so only it counts against the expansion limit.
        let declaration = self.input.entity_map.get(name, self.storage)?;
        if declaration.is_some() {
            self.input.entity_expansions += 1;
            self.input.check_entity_expansions()?;
        }
        // An external entity's text is source text; an internal entity's
        // replacement text already had its literal line ends normalized.
        let source_line_ends = !matches!(
            declaration,
            Some(crate::parser_xmloxide::validation::dtd::EntityDecl {
                kind: EntityKind::Internal(_),
                ..
            })
        );
        let replacement: Option<S::Text> =
            if let Some(crate::parser_xmloxide::validation::dtd::EntityDecl {
                kind: EntityKind::Internal(raw),
                ..
            }) = declaration
            {
                Some(
                    crate::parser_xmloxide::validation::dtd::expand_char_refs_only(
                        raw,
                        self.storage,
                    )?,
                )
            } else if let Some(crate::parser_xmloxide::validation::dtd::EntityDecl {
                kind:
                    EntityKind::External {
                        system_id,
                        public_id,
                    },
                ..
            }) = declaration
            {
                if let Some(resolver) = self.input.external_entity_resolver() {
                    let request = crate::parser_xmloxide::parser::ExternalEntityRequest {
                        name,
                        system_id,
                        public_id: public_id.as_deref(),
                    };
                    if let Some(resolved) = resolver(request) {
                        // External parsed entities may begin with a text
                        // declaration (XML 1.0 §4.3.1) which is not content.
                        self.storage.charge(resolved.len())?;
                        Some(self.storage.text(strip_text_declaration(&resolved))?)
                    } else {
                        return Err(self.input.fatal(format_args!(
                            "reference to external entity '{name}' is not supported"
                        )));
                    }
                } else {
                    return Err(self.input.fatal(format_args!(
                        "reference to external entity '{name}' is not supported"
                    )));
                }
            } else if self.input.has_pe_references || self.input.has_external_dtd {
                // Undeclared entity in tolerant mode (external DTD or PE refs
                // present, XML 1.0 §4.1 WFC: Entity Declared): preserve the
                // reference without a value.
                None
            } else if self.options.recover {
                self.input.push_diagnostic(
                    ErrorSeverity::Warning,
                    format_args!("unknown entity reference: &{name};"),
                )?;
                None
            } else {
                return Err(self
                    .input
                    .fatal(format_args!("unknown entity reference: &{name};")));
            };

        // A nested reference's content takes the range of the outermost one.
        let range = self.doc.expansion().unwrap_or(start..self.input.pos());
        let reference = NodeKind::EntityRef {
            name: self.storage.text(name)?,
            value: self.storage.optional_text(replacement.as_deref())?,
        };
        let ref_id = self
            .doc
            .push(parent, reference, Span::source(range.clone()))?;

        let Some(replacement) = replacement else {
            return Ok(());
        };
        if replacement.is_empty() {
            return Ok(());
        }
        self.include_replacement(name, &replacement, source_line_ends, ref_id, range)
    }

    /// Includes an entity's non-empty replacement text under `ref_id` (XML 1.0
    /// §4.4.2); `source_line_ends` tells whether it is source text whose line
    /// ends are still to be normalized.
    fn include_replacement(
        &mut self,
        name: &str,
        replacement: &str,
        source_line_ends: bool,
        ref_id: T::Node,
        range: Range<usize>,
    ) -> Result<(), ParseError<S>> {
        // Amplification guard (matches libxml2's max amplification factor).
        self.expansion_size += replacement.len();
        if self.expansion_size > self.input_size.saturating_mul(DEFAULT_MAX_AMPLIFICATION) {
            return Err(self
                .input
                .fatal("maximum entity amplification factor exceeded"));
        }

        self.storage.charge(replacement.len())?;
        if replacement.bytes().any(|byte| byte == b'<' || byte == b'&') {
            return self.parse_replacement_as_content(
                name,
                replacement,
                source_line_ends,
                ref_id,
                range,
            );
        }
        // Fast path: plain character data, without markup or references.
        let content = if source_line_ends {
            self.storage.line_normalized_text(replacement)?
        } else {
            self.storage.text(replacement)?
        };
        self.doc.base().push(
            ref_id,
            NodeKind::Text { content },
            Span {
                range,
                expanded: true,
            },
        )?;
        Ok(())
    }

    /// Parses an entity's replacement text as XML content (XML 1.0 §4.3.2:
    /// the replacement text must match the `content` production), attaching
    /// the parsed nodes as children of `ref_id`.
    ///
    /// A nested sub-parser is used so the replacement text is processed with
    /// the same entity declarations, namespace scope, options, and security
    /// counters as the outer document.
    fn parse_replacement_as_content(
        &mut self,
        entity_name: &str,
        replacement: &str,
        source_line_ends: bool,
        ref_id: T::Node,
        range: Range<usize>,
    ) -> Result<(), ParseError<S>> {
        if self.entity_depth >= MAX_ENTITY_DEPTH {
            return Err(self.input.fatal(format_args!(
                "entity '{entity_name}' exceeds maximum entity nesting depth"
            )));
        }

        // The replacement text is read straight into this tree, under the
        // reference, so no fragment is built and grafted.
        let tree = Expansion {
            tree: self.doc.base(),
            range,
        };
        let mut sub = XmlParser::with_tree(replacement, &self.options, self.storage, tree)?;
        sub.input.inherit_entity_resolver(&self.input);
        sub.entity_depth = self.entity_depth + 1;
        sub.source_line_ends = source_line_ends;
        sub.input_size = self.input_size;
        sub.expansion_size = self.expansion_size;
        // Inherit the element nesting depth so total depth across entity
        // expansions stays bounded by max_depth (a fresh counter per
        // sub-parser would allow MAX_ENTITY_DEPTH * max_depth stack frames —
        // enough to overflow the stack).
        sub.input.set_depth(self.input.depth());
        // Move shared state into the sub-parser (returned below).
        core::mem::swap(&mut sub.input.entity_map, &mut self.input.entity_map);
        sub.input.has_pe_references = self.input.has_pe_references;
        sub.input.has_external_dtd = self.input.has_external_dtd;
        sub.input.entity_expansions = self.input.entity_expansions;
        core::mem::swap(&mut sub.attr_types, &mut self.attr_types);
        core::mem::swap(&mut sub.attr_defaults, &mut self.attr_defaults);
        core::mem::swap(&mut sub.ns, &mut self.ns);

        let result = sub.parse_content_fragment(ref_id);

        // Restore shared state regardless of outcome.
        core::mem::swap(&mut self.input.entity_map, &mut sub.input.entity_map);
        self.input.entity_expansions = sub.input.entity_expansions;
        core::mem::swap(&mut self.attr_types, &mut sub.attr_types);
        core::mem::swap(&mut self.attr_defaults, &mut sub.attr_defaults);
        core::mem::swap(&mut self.ns, &mut sub.ns);
        self.expansion_size = sub.expansion_size;
        if !sub.input.diagnostics.is_empty() {
            for diagnostic in sub.input.diagnostics.drain_all()? {
                self.input.diagnostics.push(diagnostic)?;
            }
        }

        if let Err(e) = result {
            if matches!(e, ParseError::<S>::Resource(_)) {
                return Err(e);
            }
            let message = e.message().expect("resource refusal returned above");
            // Propagate security-limit errors and already-wrapped entity
            // errors unchanged to avoid nested message wrapping.
            if message.contains("exceeded")
                || message.contains("replacement text is not well-formed")
            {
                return Err(e);
            }
            return Err(self.input.fatal(format_args!(
                "entity '{entity_name}' replacement text is not well-formed \
                 XML content: {message}"
            )));
        }
        Ok(())
    }

    /// Parses content until end of input (used for entity replacement text,
    /// which must match the `content` production — XML 1.0 §4.3.2).
    ///
    /// Unlike [`parse_content`](Self::parse_content), end of input is the
    /// normal termination and an end tag (`</`) is an error (it would close
    /// an element opened outside the entity — WFC violation).
    fn parse_content_fragment(&mut self, parent: T::Node) -> Result<(), ParseError<S>> {
        while !self.input.at_end() {
            if self.input.looking_at(b"</") {
                return Err(self.input.fatal("unbalanced end tag"));
            }
            if self.input.looking_at(b"<![CDATA[") {
                self.parse_cdata(parent)?;
            } else if self.input.looking_at(b"<!--") {
                self.parse_comment(parent)?;
            } else if self.input.looking_at(b"<?") {
                self.parse_processing_instruction(parent)?;
            } else if self.input.peek() == Some(b'<') {
                self.parse_element(parent)?;
            } else {
                self.parse_char_data(parent)?;
            }
        }
        Ok(())
    }

    /// Checks if the input is positioned at a builtin entity reference
    /// (`&amp;`, `&lt;`, `&gt;`, `&apos;`, `&quot;`) using byte-level
    /// checks. Other names go directly to the ordinary XML Name parser.
    #[inline]
    fn is_looking_at_builtin_entity_ref(&self) -> bool {
        let remaining = self.input.remaining();
        if remaining.len() < 4 || remaining[0] != b'&' {
            return false;
        }
        let after_amp = &remaining[1..];
        after_amp.starts_with(b"lt;")
            || after_amp.starts_with(b"gt;")
            || after_amp.starts_with(b"amp;")
            || after_amp.starts_with(b"apos;")
            || after_amp.starts_with(b"quot;")
    }

    /// Checks if all entity references (`&name;`) in a raw attribute value
    /// text are declared in the entity map. Returns false if any undeclared
    /// entity ref is found (these should not be preserved via `raw_value`).
    fn all_entity_refs_declared(&self, raw: &str) -> Result<bool, ParseError<S>> {
        self.storage.charge(raw.len())?;
        let bytes = raw.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'&' && i + 1 < bytes.len() && bytes[i + 1] != b'#' {
                // Attribute parsing already validated XML 1.0 §2.3 Name.
                // Locate its ASCII delimiter without restricting Unicode names
                // to an unrelated ASCII-only grammar.
                // https://www.w3.org/TR/2008/REC-xml-20081126/#NT-Name
                let mut j = i + 1;
                while j < bytes.len() && bytes[j] != b';' {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b';' {
                    let name = &raw[i + 1..j];
                    if !is_builtin_entity(name)
                        && self.input.entity_map.get(name, self.storage)?.is_none()
                    {
                        return Ok(false);
                    }
                    i = j + 1;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
        Ok(true)
    }

    // --- Attributes ---
    // See XML 1.0 §3.1: [41] Attribute

    fn parse_attribute(&mut self) -> Result<Attribute<S>, ParseError<S>> {
        let name = self.input.parse_name()?;
        self.input.skip_whitespace()?;
        self.input.expect_byte(b'=')?;
        self.input.skip_whitespace()?;

        // Capture raw attribute value text (before entity expansion) so we
        // can preserve entity references during serialization.
        let raw_start = self.input.pos();
        let value = self.input.parse_attribute_value()?;
        let raw_end = self.input.pos();

        // Extract raw value (between quotes) — the raw slice includes the
        // outer quote chars, so trim them. Skip entirely when the raw bytes
        // contain no '&' (most attributes have no entity references).
        let raw_value = if raw_end > raw_start + 2 {
            let raw_bytes = self.input.slice(raw_start + 1, raw_end - 1);
            self.storage.charge(raw_bytes.len())?;
            if raw_bytes.contains(&b'&') {
                let raw_str = core::str::from_utf8(raw_bytes)
                    .map_err(|_| self.input.fatal("invalid UTF-8 in raw attribute value"))?;
                // Only store raw_value if it differs from the expanded value
                // (i.e., it contained entity references that got expanded) AND
                // all entity references in the raw value are declared (not
                // undeclared entities that expanded to empty string).
                self.storage.charge(raw_str.len() + value.len())?;
                if raw_str != value.as_ref() && self.all_entity_refs_declared(raw_str)? {
                    Some(self.storage.text(raw_str)?)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let (prefix, local_name) = split_name(name);

        Ok(Attribute {
            name: self.storage.text(local_name)?,
            value,
            prefix: self.storage.optional_text(prefix)?,
            namespace: None,
            raw_value,
        })
    }

    // --- Comments ---
    // See XML 1.0 §2.5: [15] Comment

    /// Stores text read from this parser's input: line ends normalized when the
    /// input is source text (XML 1.0 section 2.11), as read otherwise.
    fn input_text(&self, text: &str) -> Result<S::Text, ParseError<S>> {
        Ok(if self.source_line_ends {
            self.storage.line_normalized_text(text)?
        } else {
            self.storage.text(text)?
        })
    }

    fn parse_comment(&mut self, parent: T::Node) -> Result<(), ParseError<S>> {
        let start = self.input.pos();
        let content = parse_comment_content(&mut self.input)?;
        self.limit(LimitCounter::node)?;
        let content = self.input_text(content)?;
        self.doc.push(
            parent,
            NodeKind::Comment { content },
            Span::source(start..self.input.pos()),
        )?;
        Ok(())
    }

    // --- CDATA Sections ---
    // See XML 1.0 §2.7: [18] CDSect

    fn parse_cdata(&mut self, parent: T::Node) -> Result<(), ParseError<S>> {
        let start = self.input.pos();
        let content = parse_cdata_content(&mut self.input)?;
        self.limit(LimitCounter::character_data)?;
        let content = self.input_text(content)?;
        self.doc.push(
            parent,
            NodeKind::CData { content },
            Span::source(start..self.input.pos()),
        )?;
        Ok(())
    }

    // --- Processing Instructions ---
    // See XML 1.0 §2.6: [16] PI

    fn parse_processing_instruction(&mut self, parent: T::Node) -> Result<(), ParseError<S>> {
        let start = self.input.pos();
        let (target, data) = parse_pi_content(&mut self.input)?;
        self.limit(LimitCounter::node)?;
        let instruction = NodeKind::ProcessingInstruction {
            target: self.storage.text(target)?,
            data: data.map(|data| self.input_text(data)).transpose()?,
        };
        self.doc
            .push(parent, instruction, Span::source(start..self.input.pos()))?;
        Ok(())
    }
}

/// Strips an optional leading text declaration (`<?xml ...?>`) from external
/// parsed entity text (XML 1.0 §4.3.1: `TextDecl`).
fn strip_text_declaration(s: &str) -> &str {
    let rest = s.strip_prefix("<?xml").filter(|r| {
        r.starts_with(' ') || r.starts_with('\t') || r.starts_with('\r') || r.starts_with('\n')
    });
    if let Some(rest) = rest
        && let Some(end) = rest.find("?>")
    {
        return &rest[end + 2..];
    }
    s
}

/// Returns true if the entity name is one of the five XML builtin entities.
fn is_builtin_entity(name: &str) -> bool {
    matches!(name, "amp" | "lt" | "gt" | "apos" | "quot")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::parser_xmloxide::tree::Document;

    mod wide_tags;

    #[cfg(feature = "xmldsig")]
    #[test]
    fn scoped_parser_owns_dom_and_entity_fragments_in_current_execution() {
        // The DTD tables move into runtime state; markup entities graft all
        // sibling/parent links without a native payload copy or budget reset.
        use crate::xml::dom::storage::Accounted;
        use structured_asn1::{
            Encoding, Limits, Parser,
            memory::{Memory, MemoryAccount, MemoryError},
        };
        const SOURCE: &str = "<!DOCTYPE root [<!ENTITY leaf '<p:a id=\"nested\">A</p:a><p:b>B</p:b>'><!ENTITY parent '&leaf;'><!ATTLIST root xmlns:p CDATA 'urn:test' mode NMTOKEN ' on '>]><root id='root'>&parent;<tail/></root>";
        let run = |capacity, local, aggregate| {
            let memory = Memory::new(std::sync::Arc::new(MemoryAccount::new(capacity, aggregate)));
            let parser = Parser::new(
                Encoding::Der,
                Limits {
                    max_work: local,
                    ..Default::default()
                },
                memory.clone(),
            );
            let cursor = parser.read(&[], 0).unwrap();
            let execution = cursor.execution();
            let result =
                XmlParser::with_storage(SOURCE, &ParseOptions::default(), Accounted(&execution))
                    .and_then(XmlParser::parse);
            let refusal = match result {
                Ok(document) => {
                    let root = document.root_element().unwrap();
                    assert_eq!(document.attribute(root, "mode"), Some(" on "));
                    let outer = document.first_child(root).unwrap();
                    let inner = document.first_child(outer).unwrap();
                    let a = document.first_child(inner).unwrap();
                    let b = document.next_sibling(a).unwrap();
                    assert_eq!(document.node_name(a), Some("a"));
                    assert_eq!(document.node_name(b), Some("b"));
                    assert_eq!(document.node_namespace(a), Some("urn:test"));
                    assert_eq!(document.parent(a), Some(inner));
                    assert_eq!(document.parent(b), Some(inner));
                    assert_eq!(document.prev_sibling(b), Some(a));
                    assert_eq!(document.last_child(inner), Some(b));
                    assert_eq!(
                        document.node_name(document.next_sibling(outer).unwrap()),
                        Some("tail")
                    );
                    assert!(memory.used() > SOURCE.len());
                    drop(document);
                    None
                }
                Err(crate::parser_xmloxide::error::ParseError::Resource(
                    crate::xml::dom::ParseError::SharedExecution(error),
                )) => Some(error),
                Err(error) => panic!("unexpected syntax or allocation failure: {error}"),
            };
            assert_eq!(memory.used(), 0);
            refusal
        };
        assert_eq!(run(1 << 20, 1 << 24, 1 << 24), None);
        assert_eq!(run(1 << 20, 0, 1 << 24), Some(MemoryError::WorkExceeded));
        assert_eq!(run(1 << 20, 1 << 24, 0), Some(MemoryError::WorkExceeded));
        assert_eq!(run(0, 1 << 24, 1 << 24), Some(MemoryError::LimitExceeded));
    }

    #[test]
    fn undeclared_unicode_attribute_entity_has_no_retained_raw_value() {
        // XML 1.0 Fifth Edition §2.3 Names permits Unicode entity names.
        // An unread external subset permits omission (§4.1 Entity Declared),
        // but an absent declaration cannot authorize retained raw output.
        // https://www.w3.org/TR/2008/REC-xml-20081126/#NT-Name
        let document = parse("<!DOCTYPE root SYSTEM 'urn:unread'><root a='&β;'/>");
        let root = document.root_element().unwrap();
        let attribute = &document.attributes(root)[0];
        assert_eq!(attribute.value, "");
        assert!(attribute.raw_value.is_none());
    }

    fn parse(input: &str) -> Document {
        Document::parse_str(input).unwrap_or_else(|e| panic!("parse failed: {e}"))
    }

    #[test]
    fn returning_document_does_not_allocate_a_replacement_arena() {
        // Returning the completed tree must move its arena rather than create
        // a second 64-node document only to discard that replacement parser.
        let before = crate::parser_xmloxide::tree::ARENA_CONSTRUCTIONS.with(std::cell::Cell::get);
        let document = parse("<root/>");
        let after = crate::parser_xmloxide::tree::ARENA_CONSTRUCTIONS.with(std::cell::Cell::get);
        assert_eq!(after - before, 1);
        assert_eq!(
            document.node_name(document.root_element().unwrap()),
            Some("root")
        );
    }

    #[test]
    fn tokenized_attribute_collapse_does_not_strip_unicode_or_character_reference_tabs() {
        // The final tokenized-attribute step collapses #x20 only. Unicode
        // whitespace and tabs produced by character references remain data.
        let options = ParseOptions::default();
        let mut parser = XmlParser::new(
            "<!DOCTYPE root [<!ATTLIST root xmlns NMTOKENS #IMPLIED>]>",
            &options,
        )
        .unwrap();
        parser.parse_doctype(parser.doc.root()).unwrap();
        assert_eq!(
            parser
                .normalize_attr_value_by_type("root", "xmlns", " a  b\u{a0}c \t ")
                .unwrap(),
            "a b\u{a0}c \t"
        );
    }

    #[test]
    fn test_parse_empty_element() {
        let doc = parse("<root/>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_name(root), Some("root"));
        assert_eq!(doc.first_child(root), None);
    }

    #[test]
    fn test_parse_element_with_text() {
        let doc = parse("<greeting>Hello, world!</greeting>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_name(root), Some("greeting"));
        assert_eq!(doc.text_content(root), "Hello, world!");
    }

    #[test]
    fn test_parse_nested_elements() {
        let doc = parse("<a><b><c/></b></a>");
        let a = doc.root_element().unwrap();
        assert_eq!(doc.node_name(a), Some("a"));

        let b = doc.first_child(a).unwrap();
        assert_eq!(doc.node_name(b), Some("b"));

        let c = doc.first_child(b).unwrap();
        assert_eq!(doc.node_name(c), Some("c"));
    }

    #[test]
    fn test_parse_attributes() {
        let doc = parse("<div id=\"main\" class=\"big\"/>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.attribute(root, "id"), Some("main"));
        assert_eq!(doc.attribute(root, "class"), Some("big"));
    }

    #[test]
    fn test_parse_single_quoted_attributes() {
        let doc = parse("<div id='main'/>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.attribute(root, "id"), Some("main"));
    }

    #[test]
    fn test_parse_xml_declaration() {
        let doc = parse("<?xml version=\"1.0\" encoding=\"UTF-8\"?><root/>");
        assert_eq!(doc.version.as_deref(), Some("1.0"));
        assert_eq!(doc.encoding.as_deref(), Some("UTF-8"));
    }

    #[test]
    fn test_parse_xml_declaration_standalone() {
        let doc = parse("<?xml version=\"1.0\" standalone=\"yes\"?><root/>");
        assert_eq!(doc.standalone, Some(true));
    }

    #[test]
    fn test_parse_comment() {
        let doc = parse("<root><!-- hello --></root>");
        let root = doc.root_element().unwrap();
        let child = doc.first_child(root).unwrap();
        assert_eq!(doc.node_text(child), Some(" hello "));
    }

    #[test]
    fn test_parse_cdata() {
        let doc = parse("<root><![CDATA[x < 1 && y > 2]]></root>");
        let root = doc.root_element().unwrap();
        let child = doc.first_child(root).unwrap();
        assert_eq!(doc.node_text(child), Some("x < 1 && y > 2"));
    }

    #[test]
    fn test_parse_processing_instruction() {
        let doc = parse("<?my-pi some data?><root/>");
        let pi = doc.first_child(doc.root()).unwrap();
        assert_eq!(doc.node_name(pi), Some("my-pi"));
        assert_eq!(doc.node_text(pi), Some("some data"));
    }

    #[test]
    fn test_parse_entity_references() {
        let doc = parse("<root>&amp; &lt; &gt; &apos; &quot;</root>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.text_content(root), "& < > ' \"");
    }

    #[test]
    fn test_parse_char_reference_decimal() {
        let doc = parse("<root>&#65;</root>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.text_content(root), "A");
    }

    #[test]
    fn test_parse_char_reference_hex() {
        let doc = parse("<root>&#x41;</root>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.text_content(root), "A");
    }

    #[test]
    fn test_parse_mixed_content() {
        let doc = parse("<p>Hello <b>world</b>!</p>");
        let p = doc.root_element().unwrap();
        let children: Vec<_> = doc.children(p).collect();
        assert_eq!(children.len(), 3); // "Hello ", <b>, "!"

        assert_eq!(doc.node_text(children[0]), Some("Hello "));
        assert_eq!(doc.node_name(children[1]), Some("b"));
        assert_eq!(doc.text_content(children[1]), "world");
        assert_eq!(doc.node_text(children[2]), Some("!"));
    }

    #[test]
    fn test_parse_prefixed_element() {
        let doc = parse("<svg:rect xmlns:svg=\"http://www.w3.org/2000/svg\"/>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_name(root), Some("rect"));
        match &doc.node(root).kind {
            NodeKind::Element { prefix, .. } => {
                assert_eq!(prefix.as_deref(), Some("svg"));
            }
            _ => panic!("expected element"),
        }
    }

    #[test]
    fn test_parse_prefixed_attribute() {
        let doc = parse("<root xml:lang=\"en\"/>");
        let root = doc.root_element().unwrap();
        let attrs = doc.attributes(root);
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0].name, "lang");
        assert_eq!(attrs[0].prefix.as_deref(), Some("xml"));
        assert_eq!(attrs[0].value, "en");
    }

    #[test]
    fn test_parse_error_mismatched_tags() {
        let result = Document::parse_str("<a></b>");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_error_unexpected_eof() {
        let result = Document::parse_str("<a>");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_error_no_root() {
        let result = Document::parse_str("");
        // XML 1.0 §2.1 requires a root element
        assert!(result.is_err());
    }

    /// The XML declaration prefix that `serialize()` always emits.
    const DECL: &str = "<?xml version=\"1.0\"?>\n";

    #[test]
    fn test_roundtrip_simple() {
        let input = "<root><child>text</child></root>";
        let doc = parse(input);
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        assert_eq!(output, format!("{DECL}{input}\n"));
    }

    #[test]
    fn test_roundtrip_attributes() {
        let input = "<root attr=\"value\"><child id=\"1\"/></root>";
        let doc = parse(input);
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        assert_eq!(output, format!("{DECL}{input}\n"));
    }

    #[test]
    fn test_roundtrip_entities() {
        let input = "<root>&amp; &lt; &gt;</root>";
        let doc = parse(input);
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        // After parsing, entities are resolved to characters.
        // Serialization re-escapes them.
        assert_eq!(output, format!("{DECL}<root>&amp; &lt; &gt;</root>\n"));
    }

    #[test]
    fn test_roundtrip_comment() {
        let input = "<root><!-- comment --></root>";
        let doc = parse(input);
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        assert_eq!(output, format!("{DECL}{input}\n"));
    }

    #[test]
    fn test_roundtrip_cdata() {
        let input = "<root><![CDATA[data & stuff]]></root>";
        let doc = parse(input);
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        assert_eq!(output, format!("{DECL}{input}\n"));
    }

    #[test]
    fn test_roundtrip_pi() {
        let input = "<?target data?><root/>";
        let doc = parse(input);
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        assert_eq!(output, format!("{DECL}<?target data?>\n<root/>\n"));
    }

    /// libxml2's `xmlDocContentDumpOutput` writes each child of the document
    /// followed by one newline and keeps no white space outside the document
    /// element, so blank lines around it do not reach the output.
    #[test]
    fn document_level_nodes_are_written_one_per_line() {
        let doc = parse("\n<!-- c -->\n\n<root/>\n\n<?pi x?>\n\n");
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        assert_eq!(output, format!("{DECL}<!-- c -->\n<root/>\n<?pi x?>\n"));
    }

    #[test]
    fn test_roundtrip_xml_declaration() {
        let input = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root/>";
        let doc = parse(input);
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        assert_eq!(
            output,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root/>\n"
        );
    }

    #[test]
    fn test_whitespace_in_attribute_value() {
        let doc = parse("<root attr=\"a\tb\nc\"/>");
        let root = doc.root_element().unwrap();
        // Tabs and newlines in attribute values are normalized to spaces
        assert_eq!(doc.attribute(root, "attr"), Some("a b c"));
    }

    #[test]
    fn test_name_chars() {
        use super::super::input::{is_name_char, is_name_start_char};

        assert!(is_name_start_char('A'));
        assert!(is_name_start_char('z'));
        assert!(is_name_start_char('_'));
        assert!(is_name_start_char(':'));
        assert!(!is_name_start_char('0'));
        assert!(!is_name_start_char('-'));

        assert!(is_name_char('A'));
        assert!(is_name_char('0'));
        assert!(is_name_char('-'));
        assert!(is_name_char('.'));
        assert!(!is_name_char(' '));
    }

    #[test]
    fn test_parse_doctype_simple() {
        let doc = parse("<!DOCTYPE html><html/>");
        let root = doc.root();
        let children: Vec<_> = doc.children(root).collect();
        assert_eq!(children.len(), 2);

        match &doc.node(children[0]).kind {
            NodeKind::DocumentType {
                name,
                system_id,
                public_id,
                ..
            } => {
                assert_eq!(name, "html");
                assert_eq!(*system_id, None);
                assert_eq!(*public_id, None);
            }
            other => panic!("expected DocumentType, got {other:?}"),
        }

        assert_eq!(doc.node_name(children[1]), Some("html"));
    }

    #[test]
    fn test_parse_doctype_system() {
        let doc = parse("<!DOCTYPE root SYSTEM \"root.dtd\"><root/>");
        let root = doc.root();
        let children: Vec<_> = doc.children(root).collect();
        assert_eq!(children.len(), 2);

        match &doc.node(children[0]).kind {
            NodeKind::DocumentType {
                name,
                system_id,
                public_id,
                ..
            } => {
                assert_eq!(name, "root");
                assert_eq!(system_id.as_deref(), Some("root.dtd"));
                assert_eq!(*public_id, None);
            }
            other => panic!("expected DocumentType, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_doctype_public() {
        let doc = parse(
            "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0//EN\" \
             \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\"><html/>",
        );
        let root = doc.root();
        let children: Vec<_> = doc.children(root).collect();
        assert_eq!(children.len(), 2);

        match &doc.node(children[0]).kind {
            NodeKind::DocumentType {
                name,
                system_id,
                public_id,
                ..
            } => {
                assert_eq!(name, "html");
                assert_eq!(public_id.as_deref(), Some("-//W3C//DTD XHTML 1.0//EN"));
                assert_eq!(
                    system_id.as_deref(),
                    Some("http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd")
                );
            }
            other => panic!("expected DocumentType, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_doctype_internal_subset() {
        let doc = parse("<!DOCTYPE root [<!ELEMENT root (#PCDATA)>]><root/>");
        let root = doc.root();
        let children: Vec<_> = doc.children(root).collect();
        assert_eq!(children.len(), 2);

        match &doc.node(children[0]).kind {
            NodeKind::DocumentType {
                name,
                system_id,
                public_id,
                ..
            } => {
                assert_eq!(name, "root");
                assert_eq!(*system_id, None);
                assert_eq!(*public_id, None);
            }
            other => panic!("expected DocumentType, got {other:?}"),
        }

        assert_eq!(doc.node_name(children[1]), Some("root"));
    }

    #[test]
    fn test_parse_doctype_multiline_internal_subset() {
        let input =
            "<!DOCTYPE root [\n<!ELEMENT y (#PCDATA|x|x)*>\n<!ELEMENT root ANY>\n]>\n\n<root/>";
        let doc = parse(input);
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_name(root), Some("root"));
    }

    #[test]
    fn test_parse_doctype_with_entity() {
        let input = "<!DOCTYPE doc [\n<!ELEMENT doc (#PCDATA)>\n<!ENTITY rsqb \"]\">\n]>\n<doc>&rsqb;</doc>";
        let doc = parse(input);
        let root = doc.root_element().unwrap();
        assert_eq!(doc.text_content(root), "]");
    }

    #[test]
    fn test_parse_doctype_content_model() {
        let input = "<!DOCTYPE violation [\n<!ELEMENT violation (a,a,a,b)>\n<!ELEMENT a EMPTY>\n<!ELEMENT b EMPTY>\n]>\n<violation>\n    <a/>\n    <a/>\n    <b/>\n</violation>";
        let doc = parse(input);
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_name(root), Some("violation"));
    }

    #[test]
    fn test_parse_doctype_with_crlf() {
        // Test with CRLF line endings (like the OASIS conformance tests)
        let input =
            "<!DOCTYPE doc\r\n[\r\n<!ELEMENT doc ANY>\r\n<!ELEMENT a (doc?)>\r\n]>\r\n<doc/>";
        let doc = parse(input);
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_name(root), Some("doc"));
    }

    #[test]
    fn test_parse_doctype_attlist() {
        let input = "<!DOCTYPE root [\n<!ELEMENT root EMPTY>\n<!ATTLIST root\n    token\tNMTOKEN\t\t#REQUIRED\n    >\n\n    <!-- comment -->\n]>\n<root token=\"dev@null\"/>";
        let doc = parse(input);
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_name(root), Some("root"));
    }

    #[test]
    fn test_parse_doctype_comment_with_apostrophe() {
        // Apostrophes in DTD comments must not confuse the bracket scanner
        let input = "<!DOCTYPE root [\n<!ELEMENT root ANY>\n<!-- can't break -->\n]>\n<root/>";
        let doc = parse(input);
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_name(root), Some("root"));
    }

    #[test]
    fn test_roundtrip_doctype() {
        // Simple DOCTYPE: each document child takes its own line, as libxml2
        // writes them, whatever the input put between them.
        let input = "<!DOCTYPE html><html/>";
        let doc = parse(input);
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        assert_eq!(output, format!("{DECL}<!DOCTYPE html>\n<html/>\n"));

        // DOCTYPE with SYSTEM
        let input = "<!DOCTYPE root SYSTEM \"root.dtd\"><root/>";
        let doc = parse(input);
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        assert_eq!(
            output,
            format!("{DECL}<!DOCTYPE root SYSTEM \"root.dtd\">\n<root/>\n")
        );

        // DOCTYPE with PUBLIC
        let input = "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0//EN\" \
                      \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\"><html/>";
        let doc = parse(input);
        let output = crate::parser_xmloxide::serial::serialize(&doc);
        assert_eq!(
            output,
            format!(
                "{DECL}<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0//EN\" \
                 \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n<html/>\n"
            )
        );
    }

    // --- Namespace resolution tests ---

    #[test]
    fn test_parse_default_namespace() {
        let doc = parse("<root xmlns=\"http://example.com\"/>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_namespace(root), Some("http://example.com"));
    }

    #[test]
    fn test_parse_prefixed_namespace() {
        let doc = parse("<ns:root xmlns:ns=\"http://example.com\"/>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_name(root), Some("root"));
        assert_eq!(doc.node_namespace(root), Some("http://example.com"));
        match &doc.node(root).kind {
            NodeKind::Element { prefix, .. } => {
                assert_eq!(prefix.as_deref(), Some("ns"));
            }
            _ => panic!("expected element"),
        }
    }

    #[test]
    fn test_parse_nested_namespace() {
        // Child elements inherit the default namespace from the parent.
        let doc = parse("<root xmlns=\"http://example.com\"><child/></root>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_namespace(root), Some("http://example.com"));

        let child = doc.first_child(root).unwrap();
        assert_eq!(doc.node_name(child), Some("child"));
        assert_eq!(doc.node_namespace(child), Some("http://example.com"));
    }

    #[test]
    fn test_parse_namespace_override() {
        // A child element can override the parent's default namespace.
        let doc = parse(
            "<root xmlns=\"http://example.com\">\
             <child xmlns=\"http://other.com\"/>\
             </root>",
        );
        let root = doc.root_element().unwrap();
        assert_eq!(doc.node_namespace(root), Some("http://example.com"));

        let child = doc.first_child(root).unwrap();
        assert_eq!(doc.node_namespace(child), Some("http://other.com"));
    }

    #[test]
    fn test_parse_xml_namespace() {
        // The xml: prefix is always bound to the XML namespace URI.
        let doc = parse("<root xml:lang=\"en\"/>");
        let root = doc.root_element().unwrap();
        let attrs = doc.attributes(root);
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0].name, "lang");
        assert_eq!(attrs[0].prefix.as_deref(), Some("xml"));
        assert_eq!(
            attrs[0].namespace.as_deref(),
            Some("http://www.w3.org/XML/1998/namespace")
        );
    }

    #[test]
    fn test_parse_attribute_namespace() {
        // Prefixed attributes get their namespace resolved.
        let doc = parse("<root xmlns:app=\"http://example.com/app\" app:version=\"2.0\"/>");
        let root = doc.root_element().unwrap();
        let attrs = doc.attributes(root);

        // Find the app:version attribute
        let version_attr = attrs.iter().find(|a| a.name == "version").unwrap();
        assert_eq!(version_attr.prefix.as_deref(), Some("app"));
        assert_eq!(
            version_attr.namespace.as_deref(),
            Some("http://example.com/app")
        );

        // The xmlns:app attribute should not have a resolved namespace itself.
        let xmlns_attr = attrs.iter().find(|a| a.name == "app").unwrap();
        assert_eq!(xmlns_attr.prefix.as_deref(), Some("xmlns"));
        assert_eq!(xmlns_attr.namespace, None);
    }

    // -- General entity inclusion in content (issue #43) --------------------
    //
    // XML 1.0 §4.4 "Included": a general entity referenced in content has
    // its replacement text parsed as content. §4.5: character references in
    // the declaration are expanded when the replacement text is built.

    #[test]
    fn test_parse_entity_charref_replacement() {
        let doc = parse("<!DOCTYPE d [<!ENTITY e \"caf&#233;\">]><d>&e;</d>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.text_content(root), "caf\u{e9}");
    }

    #[test]
    fn test_parse_entity_nested_reference() {
        let doc = parse("<!DOCTYPE d [<!ENTITY a \"XYZ\"><!ENTITY b \"&a;\">]><d>&b;</d>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.text_content(root), "XYZ");
        // Tree shape: EntityRef(b) -> EntityRef(a) -> Text("XYZ").
        let outer = doc.first_child(root).unwrap();
        let NodeKind::EntityRef { ref name, .. } = doc.node(outer).kind else {
            panic!("expected EntityRef, got {:?}", doc.node(outer).kind);
        };
        assert_eq!(name, "b");
        let inner = doc.first_child(outer).unwrap();
        let NodeKind::EntityRef { ref name, .. } = doc.node(inner).kind else {
            panic!("expected EntityRef, got {:?}", doc.node(inner).kind);
        };
        assert_eq!(name, "a");
    }

    #[test]
    fn test_parse_entity_amp_double_reference() {
        // "&#38;amp;" builds replacement text "&amp;", which is then parsed
        // as content, yielding "&".
        let doc = parse("<!DOCTYPE d [<!ENTITY e \"&#38;amp;\">]><d>&e;</d>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.text_content(root), "&");
    }

    #[test]
    fn test_parse_entity_markup_content() {
        // Markup in the replacement text becomes real element children of
        // the EntityRef node — not escaped text.
        let doc = parse("<!DOCTYPE d [<!ENTITY e \"<b>hi</b>\">]><d>&e;</d>");
        let root = doc.root_element().unwrap();
        assert_eq!(doc.text_content(root), "hi");
        let entity_ref = doc.first_child(root).unwrap();
        let element = doc.first_child(entity_ref).unwrap();
        assert_eq!(doc.node_name(element), Some("b"));
        // Serialization re-emits the entity reference, preserving roundtrip.
        let out = crate::parser_xmloxide::serial::serialize(&doc);
        assert!(
            out.contains("<d>&e;</d>"),
            "unexpected serialization: {out}"
        );
    }

    #[test]
    fn unicode_entity_names_use_the_same_content_parser() {
        // Dispatch must not use an ASCII-only duplicate of XML's Name grammar:
        // a general entity includes markup, irrespective of its name spelling.
        let doc = parse("<!DOCTYPE root [<!ENTITY \u{540d} '<child/>'>]><root>&\u{540d};</root>");
        let root = doc.root_element().unwrap();
        let reference = doc.first_child(root).unwrap();
        assert!(
            matches!(&doc.node(reference).kind, NodeKind::EntityRef { name, .. } if name == "\u{540d}")
        );
        let child = doc.first_child(reference).unwrap();
        assert_eq!(doc.node_name(child), Some("child"));
    }

    #[test]
    fn test_parse_entity_charref_markup() {
        // "&#60;b>hi&#60;/b>" expands to "<b>hi</b>" at declaration time
        // (§4.5) and must be parsed as markup at reference time.
        let doc = parse("<!DOCTYPE d [<!ENTITY e \"&#60;b>hi&#60;/b>\">]><d>&e;</d>");
        let root = doc.root_element().unwrap();
        let entity_ref = doc.first_child(root).unwrap();
        let element = doc.first_child(entity_ref).unwrap();
        assert_eq!(doc.node_name(element), Some("b"));
        assert_eq!(doc.text_content(root), "hi");
    }

    #[test]
    fn test_parse_entity_markup_roundtrip() {
        // parse -> serialize -> parse must preserve the element structure
        // inside the entity expansion.
        let input = "<!DOCTYPE d [<!ENTITY e \"<b>hi</b>\">]><d>&e;</d>";
        let doc = parse(input);
        let out = crate::parser_xmloxide::serial::serialize(&doc);
        let doc2 = parse(&out);
        let root2 = doc2.root_element().unwrap();
        assert_eq!(doc2.text_content(root2), "hi");
        let entity_ref = doc2.first_child(root2).unwrap();
        let element = doc2.first_child(entity_ref).unwrap();
        assert_eq!(doc2.node_name(element), Some("b"));
    }

    #[test]
    fn test_parse_entity_unbalanced_markup_rejected() {
        // §4.3.2: replacement text must match the content production; an
        // unbalanced start tag is not well-formed.
        let result = Document::parse_str("<!DOCTYPE d [<!ENTITY e \"<b>hi\">]><d>&e;</d>");
        assert!(
            result.is_err(),
            "unbalanced entity content must be rejected"
        );
    }

    #[test]
    fn test_parse_entity_split_tags_rejected() {
        // A start tag in one entity and its end tag in another violates
        // WFC: Element Type Match within the replacement text.
        let result = Document::parse_str(
            "<!DOCTYPE d [<!ENTITY open \"<b>\"><!ENTITY close \"</b>\">]><d>&open;hi&close;</d>",
        );
        assert!(result.is_err(), "split tag pair must be rejected");
    }

    #[test]
    fn test_parse_entity_namespace_inherited() {
        // Elements produced by entity expansion resolve namespaces in scope
        // at the point of reference.
        let doc = parse("<!DOCTYPE d [<!ENTITY e \"<b/>\">]><d xmlns=\"urn:x\">&e;</d>");
        let root = doc.root_element().unwrap();
        let entity_ref = doc.first_child(root).unwrap();
        let element = doc.first_child(entity_ref).unwrap();
        let NodeKind::Element { ref namespace, .. } = doc.node(element).kind else {
            panic!("expected Element, got {:?}", doc.node(element).kind);
        };
        assert_eq!(namespace.as_deref(), Some("urn:x"));
    }

    #[test]
    fn test_parse_entity_nesting_depth_limit() {
        // A 40-deep reference chain exceeds MAX_ENTITY_DEPTH when expanded.
        use std::fmt::Write as _;
        let mut dtd = String::from("<!ENTITY e0 \"<b/>\">");
        for i in 1..40u32 {
            let _ = write!(dtd, "<!ENTITY e{i} \"<b>&e{};</b>\">", i - 1);
        }
        let xml = format!("<!DOCTYPE d [{dtd}]><d>&e39;</d>");
        let result = Document::parse_str(&xml);
        let Err(err) = result else {
            panic!("expected depth-limited parse to fail");
        };
        assert!(
            err.syntax_message().contains("depth"),
            "unexpected error message: {}",
            err.syntax_message()
        );
    }

    #[test]
    fn test_parse_entity_amplification_rejected() {
        // Many references to a large entity trip the amplification guard
        // (or the expansion counter) — billion-laughs protection.
        let mut xml = String::from(
            "<!DOCTYPE d [<!ENTITY a \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\">\
             <!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\">\
             <!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">\
             <!ENTITY e \"&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;\">]><d>",
        );
        for _ in 0..20 {
            xml.push_str("&e;");
        }
        xml.push_str("</d>");
        let result = Document::parse_str(&xml);
        let Err(err) = result else {
            panic!("expected amplification attack to be rejected");
        };
        assert!(
            err.syntax_message().contains("amplification")
                || err.syntax_message().contains("expansion limit"),
            "unexpected error message: {}",
            err.syntax_message()
        );
    }
}
