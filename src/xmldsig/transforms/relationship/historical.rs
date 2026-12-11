//! libxmlsec1's historical output of the OPC Relationship transform, the form
//! signatures made by older xmlsec versions digest. It follows libxmlsec1
//! master's `src/relationship.c` where `XMLSEC_TRANSFORMCTX_FLAGS_RELATIONSHIP_LEGACY`
//! selects, which serializes the libxml2 tree of the part rather than
//! normalizing it as ISO/IEC 29500-2 section 13.2.4.24 specifies:
//!
//! - no markup compatibility processing and no vocabulary check: every node
//!   of the part is written, foreign elements and attributes included;
//! - a text, comment or processing instruction node is written as an empty
//!   element of its libxml2 name (`text`, `comment`, the target); a CDATA
//!   section, which libxml2 keeps as a nameless node, is not written;
//! - in each list of siblings the other nodes are written as they come and
//!   the `Relationship` elements after them, sorted by `Id`; a `Relationship`
//!   no selector names is left out, and its content is written;
//! - an element is written by its local name with one unprefixed `xmlns`
//!   carrying the first namespace it declares, and its attributes as written,
//!   a Relationships-namespace `TargetMode` unprefixed;
//! - `Id`, `Type` and the selectors' values match by local name in any
//!   namespace, exactly.
//!
//! The chain canonicalizes that output next, which libxmlsec1 parses first
//! with libxml2: an attribute keeps a prefix the output never declares (a
//! namespace error, which leaves the document well-formed), named by its
//! qualified name in no namespace, while a comment or instruction outside the
//! root makes a second root element, which is not well-formed and is
//! refused. The output is written as that canonical form directly (inclusive
//! C14N 1.0, which the chain requires next and which then leaves it as it
//! is), so it never goes through a parser that refuses an undeclared prefix.
//!
//! libxml2 keeps a CDATA section and the text around it as separate nodes
//! and lists an element's declarations in the order they are written; the
//! core document folds CDATA into its text node and keeps the bindings in
//! scope. Both are read from the part's source text, through the nodes'
//! source ranges, so the output is the one libxmlsec1 writes for the part.

use super::super::parameters::Selector;
use super::super::{TransformError, TransformExecutionBudget};
use super::{CurrentBudget, CurrentFilter, Output, REL, invalid};
use crate::c14n::scratch::{List, Scratch};
use crate::xml::dom::storage::Storage;
use crate::xml::dom::{Document, Node};

#[cfg(test)]
mod tests;

/// A `Relationship` element of one list of siblings, held for sorting.
struct Item<'a, D: Storage> {
    node: Node<'a, 'a, D>,
    /// Its `Id`, matched by local name.
    id: Option<&'a str>,
    /// Its position in the list, which orders equal `Id`s.
    index: usize,
}

/// One list of siblings being written.
struct Frame<'a, S: Scratch, D: Storage> {
    /// The next sibling of the first pass, which writes all but the
    /// `Relationship` elements.
    next: Option<Node<'a, 'a, D>>,
    /// The `Relationship` elements, written after the first pass.
    items: S::Values<Item<'a, D>>,
    sorted: bool,
    cursor: usize,
    /// The element whose children these are, closed when the list ends;
    /// `None` for the document's own children.
    owner: Option<&'a str>,
    /// The default namespace the output's reading has in scope here.
    default: &'a str,
}

impl<'a, S: Scratch, D: Storage> Frame<'a, S, D> {
    /// The list starting at `next`, children of `owner`, under `default`.
    fn new(
        next: Option<Node<'a, 'a, D>>,
        owner: Option<&'a str>,
        default: &'a str,
        scratch: &S,
    ) -> Self {
        Self {
            next,
            items: scratch.values(),
            sorted: false,
            cursor: 0,
            owner,
            default,
        }
    }
}

/// An attribute of the output as libxml2 reads it back: its prefix and
/// name as written, and its value.
#[derive(Clone, Copy)]
struct Written<'a> {
    prefix: Option<&'a str>,
    name: &'a str,
    value: &'a str,
}

impl Written<'_> {
    /// Whether the attribute is in the XML namespace, the one prefix the
    /// output can use bound without a declaration.
    fn in_xml_namespace(&self) -> bool {
        self.prefix == Some("xml")
    }

    /// Its C14N sort key: no-namespace attributes first, by their name (a
    /// prefix the output does not declare is part of it), then those in
    /// the XML namespace, by local name (C14N 1.0 section 2.2, "Attribute
    /// Nodes"). <https://www.w3.org/TR/2001/REC-xml-c14n-20010315#DocumentOrder>
    fn key(&self) -> (bool, impl Iterator<Item = u8> + '_) {
        let xml = self.in_xml_namespace();
        let prefix = self.prefix.filter(|_| !xml);
        (
            xml,
            prefix
                .into_iter()
                .flat_map(|prefix| prefix.bytes().chain(core::iter::once(b':')))
                .chain(self.name.bytes()),
        )
    }
}

/// What a step of the walk asks for after it releases the current frame.
enum Step<'a, D: Storage> {
    /// Write the element and then its children.
    Element(Node<'a, 'a, D>),
    /// The list is written: close its owner.
    Close(Option<&'a str>),
    Continue,
}

/// The historical output of the part `document` for `selectors`.
pub(in crate::xmldsig::transforms) fn normalize_in<'a, S: Scratch, D: Storage>(
    document: &'a Document<'a, D>,
    selectors: &[impl Selector],
    budget: &TransformExecutionBudget,
    scratch: &S,
) -> Result<S::Bytes, TransformError> {
    let current = CurrentBudget {
        original: budget,
        node_filter: CurrentFilter {
            original: &budget.node_filter,
            scratch,
        },
    };
    let budget = &current;
    let source = document.input_text();
    let mut output = Output {
        bytes: scratch.bytes(),
        budget,
        failure: None,
    };
    let mut frames = scratch.values();
    // One list holds each start tag's attributes in turn while they sort.
    let mut attributes = scratch.values();
    let root = Frame::<S, D>::new(document.root().first_child(), None, "", scratch);
    budget.opc_workspace.push(&mut frames, root)?;
    loop {
        let top_level = frames.len() == 1;
        let Some(frame) = frames.last_mut() else {
            break;
        };
        let default = frame.default;
        let step = if let Some(node) = frame.next {
            frame.next = node.next_sibling();
            budget.node_filter.charge(1)?;
            if node.is_element() {
                if is_relationship(node) {
                    let id = attribute(node, "Id", budget)?;
                    let index = frame.items.len();
                    budget
                        .opc_workspace
                        .push(&mut frame.items, Item { node, id, index })?;
                    Step::Continue
                } else {
                    Step::Element(node)
                }
            } else {
                write_leaf(node, top_level, source, budget, &mut output)?;
                Step::Continue
            }
        } else if !frame.sorted {
            sort(&mut frame.items, budget, scratch)?;
            frame.sorted = true;
            Step::Continue
        } else if let Some((node, id)) = frame
            .items
            .get(frame.cursor)
            .map(|item| (item.node, item.id))
        {
            frame.cursor += 1;
            if selected(node, id, selectors, budget)? {
                Step::Element(node)
            } else {
                Step::Continue
            }
        } else {
            Step::Close(frame.owner)
        };
        match step {
            Step::Element(node) => {
                let default = open_element(
                    node,
                    default,
                    source,
                    &mut attributes,
                    (budget, scratch),
                    &mut output,
                )?;
                let owner = Some(node.tag_name().name());
                let children = Frame::new(node.first_child(), owner, default, scratch);
                if node.first_child().is_some() {
                    budget.opc_workspace.enter(frames.len())?;
                }
                budget.opc_workspace.push(&mut frames, children)?;
            }
            Step::Close(owner) => {
                frames.pop();
                if let Some(name) = owner {
                    output.write_all(b"</")?;
                    output.write_all(name.as_bytes())?;
                    output.write_all(b">")?;
                }
            }
            Step::Continue => {}
        }
    }
    // Only the root element writes anything at the top level: without it the
    // output is an empty document, which the canonicalization's parser
    // refuses (XML 1.0 section 2.1).
    if output.bytes.is_empty() {
        return Err(invalid(
            "the historical relationship output left out the document element",
        ));
    }
    Ok(output.bytes)
}

fn is_relationship<D: Storage>(node: Node<'_, '_, D>) -> bool {
    let tag = node.tag_name();
    tag.namespace() == Some(REL) && tag.name() == "Relationship"
}

/// The value of the first attribute of `node` named `local` in any
/// namespace, as libxml2's `xmlHasProp` finds it.
fn attribute<'a, S: Scratch, D: Storage>(
    node: Node<'a, 'a, D>,
    local: &str,
    budget: &CurrentBudget<'_, S>,
) -> Result<Option<&'a str>, TransformError> {
    for attribute in node.attributes() {
        budget
            .node_filter
            .charge(attribute.name().len().max(local.len()))?;
        if attribute.name() == local {
            return Ok(Some(attribute.value()));
        }
    }
    Ok(None)
}

/// Sorts a list's `Relationship` elements by `Id`: one without an `Id`
/// first, equal `Id`s in document order.
fn sort<S: Scratch, D: Storage>(
    items: &mut S::Values<Item<'_, D>>,
    budget: &CurrentBudget<'_, S>,
    scratch: &S,
) -> Result<(), TransformError> {
    let longest = items
        .iter()
        .map(|item| item.id.map_or(0, str::len))
        .max()
        .unwrap_or(0);
    // Comparison visits are charged conservatively before sorting.
    let work = items
        .len()
        .checked_mul(4 * (items.len().max(1).ilog2() as usize + 1) * longest.max(1))
        .ok_or_else(|| invalid("sort work overflow"))?;
    budget.node_filter.charge(work)?;
    items.sort(|left, right| {
        scratch.charge(
            left.id
                .map_or(0, str::len)
                .max(right.id.map_or(0, str::len)),
        )?;
        Ok(left.id.cmp(&right.id).then(left.index.cmp(&right.index)))
    })?;
    Ok(())
}

/// Whether a selector names the `Relationship` element `node` of `Id` `id`:
/// one without an `Id` is left out, as libxmlsec1 leaves it out.
fn selected<S: Scratch, D: Storage>(
    node: Node<'_, '_, D>,
    id: Option<&str>,
    selectors: &[impl Selector],
    budget: &CurrentBudget<'_, S>,
) -> Result<bool, TransformError> {
    let Some(id) = id else {
        return Ok(false);
    };
    // The relationship's Type, read once; a missing one matches no
    // SourceType, an empty value included.
    let mut kind: Option<Option<&str>> = None;
    for selector in selectors {
        let (_, parameter, expected) = selector.parameter();
        let actual = if parameter == "SourceId" {
            id
        } else {
            let found = match kind {
                Some(found) => found,
                None => *kind.insert(attribute(node, "Type", budget)?),
            };
            let Some(found) = found else {
                // The selector is still visited, so its comparison is paid.
                budget.node_filter.charge(expected.len().max(1))?;
                continue;
            };
            found
        };
        budget
            .node_filter
            .charge(expected.len().max(actual.len()))?;
        if actual == expected {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Writes a node that is not an element as libxmlsec1's historical output
/// does: an empty element of its libxml2 name, none for a CDATA section and
/// none for text outside the root, which libxml2 does not keep. A comment or
/// instruction outside the root would be a second root element, which
/// libxml2 refuses to read as a document (XML 1.0 section 2.1), so the
/// canonicalization after it fails in libxmlsec1 and the output is refused.
fn write_leaf<B: crate::c14n::scratch::Bytes, S: Scratch, D: Storage>(
    node: Node<'_, '_, D>,
    top_level: bool,
    source: &str,
    budget: &CurrentBudget<'_, S>,
    output: &mut Output<'_, B>,
) -> Result<(), TransformError> {
    if node.is_text() {
        if top_level {
            return Ok(());
        }
        for _ in 0..text_runs(node, source, budget)? {
            output.write_all(b"<text></text>")?;
        }
        return Ok(());
    }
    if top_level && (node.is_comment() || node.pi().is_some()) {
        return Err(invalid(
            "the historical relationship output of a comment or instruction outside the root element is not a document",
        ));
    }
    if node.is_comment() {
        output.write_all(b"<comment></comment>")?;
    } else if let Some(instruction) = node.pi() {
        let target = instruction.target.as_bytes();
        output.write_all(b"<")?;
        output.write_all(target)?;
        output.write_all(b"></")?;
        output.write_all(target)?;
        output.write_all(b">")?;
    }
    Ok(())
}

/// The source text of `node`, which its range indexes only where the parse
/// read the node from it.
fn written<'s, S: Scratch, D: Storage>(
    node: Node<'_, '_, D>,
    source: &'s str,
    budget: &CurrentBudget<'_, S>,
) -> Result<&'s str, TransformError> {
    let text = source_text(node, source)?;
    budget.node_filter.charge(text.len())?;
    Ok(text)
}

/// [`written`] without the charge, for a caller that charges what it reads.
fn source_text<'s, D: Storage>(
    node: Node<'_, '_, D>,
    source: &'s str,
) -> Result<&'s str, TransformError> {
    node.has_actionable_range()
        .then(|| source.get(node.range()))
        .flatten()
        .ok_or_else(|| invalid("the historical relationship output needs the part as written"))
}

/// How many text nodes libxml2 makes of the text node `node`: one for each
/// non-empty run of character data between the CDATA sections it folds.
/// Markup cannot appear in character data, so `<![CDATA[` opens a section
/// and `]]>` closes it (XML 1.0 section 2.7).
fn text_runs<S: Scratch, D: Storage>(
    node: Node<'_, '_, D>,
    source: &str,
    budget: &CurrentBudget<'_, S>,
) -> Result<usize, TransformError> {
    const OPEN: &str = "<![CDATA[";
    const CLOSE: &str = "]]>";
    let mut rest = written(node, source, budget)?;
    let mut runs = 0;
    while let Some(start) = rest.find(OPEN) {
        runs += usize::from(start != 0);
        let section = &rest[start + OPEN.len()..];
        let end = section
            .find(CLOSE)
            .ok_or_else(|| invalid("unterminated CDATA section"))?;
        rest = &section[end + CLOSE.len()..];
    }
    Ok(runs + usize::from(!rest.is_empty()))
}

/// The namespace `prefix` is bound to in scope on `element`, empty when
/// unbound; each in-scope binding compared is charged, so inherited bindings
/// ahead of it are paid for. `xmlns:xml` is never a first declaration
/// ([`scan_start_tag`]), so `xml` needs no case of its own.
fn declared_namespace<'a, S: Scratch, D: Storage>(
    element: Node<'a, 'a, D>,
    prefix: Option<&str>,
    budget: &CurrentBudget<'_, S>,
) -> Result<&'a str, TransformError> {
    for namespace in element.namespaces() {
        budget.node_filter.charge(1)?;
        if namespace.name() == prefix {
            return Ok(namespace.uri());
        }
    }
    Ok("")
}

/// A namespace declaration written on a start tag.
enum Declaration<'s> {
    /// `xmlns="..."`.
    Default,
    /// `xmlns:prefix="..."`.
    Prefixed(&'s str),
}

impl<'s> Declaration<'s> {
    /// The prefix the declaration binds, as a lookup names it.
    fn prefix(&self) -> Option<&'s str> {
        match self {
            Self::Default => None,
            Self::Prefixed(prefix) => Some(prefix),
        }
    }
}

/// The first namespace declaration written on the start tag of `element`,
/// as libxml2 lists the declarations it reads; only the bytes of the start
/// tag read are charged, not the element's whole source range.
fn first_declaration<'s, S: Scratch, D: Storage>(
    element: Node<'_, '_, D>,
    source: &'s str,
    budget: &CurrentBudget<'_, S>,
) -> Result<Option<Declaration<'s>>, TransformError> {
    scan_start_tag(source_text(element, source)?, &|read| {
        budget.node_filter.charge(read)
    })
}

/// How many start-tag bytes are scanned between charges: the work done
/// before an exhausted allowance stops the scan stays within this bound.
const START_TAG_SCAN_STEP: usize = 256;

/// The first namespace declaration of the start tag `text` begins with,
/// charging each byte read to `charge` as the scan goes, never the rest of
/// the element. libxml2 keeps no definition for `xmlns:xml`, which is bound
/// without one (Namespaces in XML 1.0 section 3), so it is not a first
/// declaration.
fn scan_start_tag<'t>(
    text: &'t str,
    charge: &dyn Fn(usize) -> Result<(), TransformError>,
) -> Result<Option<Declaration<'t>>, TransformError> {
    let mut cursor = StartTagCursor {
        bytes: text.as_bytes(),
        at: 1,
        charged: 0,
        charge,
    };
    let found = scan_attributes(text, &mut cursor)?;
    (cursor.charge)(cursor.at - cursor.charged)?;
    Ok(found)
}

/// A position in a start tag whose bytes are charged in bounded steps.
struct StartTagCursor<'t, 'c> {
    bytes: &'t [u8],
    at: usize,
    charged: usize,
    charge: &'c dyn Fn(usize) -> Result<(), TransformError>,
}

impl StartTagCursor<'_, '_> {
    /// The byte at the position, if any.
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// Moves past one byte, charging the step it completes.
    fn bump(&mut self) -> Result<(), TransformError> {
        self.at += 1;
        if self.at - self.charged >= START_TAG_SCAN_STEP {
            (self.charge)(self.at - self.charged)?;
            self.charged = self.at;
        }
        Ok(())
    }

    /// Moves past every byte `keep` holds for.
    fn skip(&mut self, keep: impl Fn(u8) -> bool) -> Result<(), TransformError> {
        while self.peek().is_some_and(&keep) {
            self.bump()?;
        }
        Ok(())
    }
}

/// The scan of [`scan_start_tag`], leaving `cursor` just past what it read.
fn scan_attributes<'t>(
    text: &'t str,
    cursor: &mut StartTagCursor<'_, '_>,
) -> Result<Option<Declaration<'t>>, TransformError> {
    let malformed = || invalid("unreadable start tag");
    let space = |byte: u8| matches!(byte, b' ' | b'\t' | b'\r' | b'\n');
    // XML 1.0 section 3.1: '<' Name (S Attribute)* S? ('>' | '/>'), each
    // Attribute Name Eq AttValue with the value in matching quotes.
    cursor.skip(|byte| !space(byte) && !matches!(byte, b'>' | b'/'))?;
    loop {
        cursor.skip(space)?;
        match cursor.peek() {
            Some(b'>' | b'/') => {
                cursor.bump()?;
                return Ok(None);
            }
            Some(_) => {}
            None => return Err(malformed()),
        }
        let start = cursor.at;
        cursor.skip(|byte| byte != b'=' && !space(byte))?;
        let name = &text[start..cursor.at];
        cursor.skip(space)?;
        if cursor.peek() != Some(b'=') {
            return Err(malformed());
        }
        cursor.bump()?;
        cursor.skip(space)?;
        let quote = cursor.peek().ok_or_else(malformed)?;
        if !matches!(quote, b'"' | b'\'') {
            return Err(malformed());
        }
        cursor.bump()?;
        cursor.skip(|byte| byte != quote)?;
        if cursor.peek().is_none() {
            return Err(malformed());
        }
        cursor.bump()?;
        if name == "xmlns" {
            return Ok(Some(Declaration::Default));
        }
        if let Some(prefix) = name.strip_prefix("xmlns:")
            && prefix != "xml"
        {
            return Ok(Some(Declaration::Prefixed(prefix)));
        }
    }
}

/// Writes the start tag of `element`, under the default namespace `inherited`
/// of the output's reading, as the canonical form of libxmlsec1's historical
/// start tag; returns the default namespace in scope for its children.
fn open_element<'a, B: crate::c14n::scratch::Bytes, S: Scratch, D: Storage>(
    element: Node<'a, 'a, D>,
    inherited: &'a str,
    source: &str,
    attributes: &mut S::Values<Written<'a>>,
    (budget, scratch): (&CurrentBudget<'_, S>, &S),
    output: &mut Output<'_, B>,
) -> Result<&'a str, TransformError> {
    let relationship = is_relationship(element);
    output.write_all(b"<")?;
    output.write_all(element.tag_name().name().as_bytes())?;
    // libxmlsec1 writes one unprefixed declaration carrying the element's
    // first; canonicalization keeps it where it changes the default in scope
    // (C14N 1.0 section 2.3, "Namespace Nodes").
    // https://www.w3.org/TR/2001/REC-xml-c14n-20010315#ProcessingModel
    let mut default = inherited;
    if let Some(declaration) = first_declaration(element, source, budget)? {
        // Declared on this element, so the binding in scope is the one declared.
        default = declared_namespace(element, declaration.prefix(), budget)?;
        // The output is canonical XML, which must fail on a relative
        // namespace URI (C14N 1.0 section 2.1).
        // https://www.w3.org/TR/2001/REC-xml-c14n-20010315#DataModel
        budget.node_filter.charge(default.len())?;
        if !default.is_empty() && !crate::c14n::xml_base::has_scheme(default) {
            return Err(invalid(
                "the historical relationship output declares a relative namespace",
            ));
        }
        if default != inherited {
            write_attribute(output, None, "xmlns", default)?;
        }
    }
    let mut target_mode = false;
    let mut unprefixed_target_mode = false;
    for attribute in element.attributes() {
        budget.node_filter.charge(1)?;
        if attribute.name() == "TargetMode" {
            match attribute.namespace() {
                None => {
                    unprefixed_target_mode = true;
                    target_mode = true;
                }
                Some(REL) => target_mode = true,
                Some(_) => {}
            }
        }
        // The values stay RFC 3987 IRIs in every edition: a tab or line break
        // in a relationship Type or Target is refused (RFC 3987 section 2.2).
        // https://www.rfc-editor.org/rfc/rfc3987#section-2.2
        if relationship
            && matches!(attribute.name(), "Type" | "Target")
            && matches!(attribute.namespace(), None | Some(REL))
        {
            // The value is charged before it is scanned.
            budget.node_filter.charge(attribute.value().len())?;
            if attribute.value().contains(['\t', '\n', '\r']) {
                return Err(invalid(
                    "relationship Type and Target must not hold tabs or line breaks",
                ));
            }
        }
    }
    while attributes.pop().is_some() {}
    let mut rel_target_mode_written = false;
    for attribute in element.attributes() {
        budget.node_filter.charge(1)?;
        let written = if attribute.namespace() == Some(REL) && attribute.name() == "TargetMode" {
            // The Relationships-namespace TargetMode is that attribute: the
            // first is written unprefixed unless an unprefixed one is present.
            if unprefixed_target_mode || rel_target_mode_written {
                continue;
            }
            rel_target_mode_written = true;
            Written {
                prefix: None,
                name: "TargetMode",
                value: attribute.value(),
            }
        } else {
            Written {
                prefix: attribute.prefix(),
                name: attribute.name(),
                value: attribute.value(),
            }
        };
        budget.opc_workspace.push(attributes, written)?;
    }
    if relationship && !target_mode {
        budget.opc_workspace.push(
            attributes,
            Written {
                prefix: None,
                name: "TargetMode",
                value: "Internal",
            },
        )?;
    }
    let longest = attributes
        .iter()
        .map(|attribute| attribute.prefix.map_or(0, str::len) + attribute.name.len())
        .max()
        .unwrap_or(0);
    // Comparison visits are charged conservatively before sorting.
    let work = attributes
        .len()
        .checked_mul(4 * (attributes.len().max(1).ilog2() as usize + 1) * (longest + 1))
        .ok_or_else(|| invalid("sort work overflow"))?;
    budget.node_filter.charge(work)?;
    attributes.sort(|left, right| {
        let ((left_xml, left_name), (right_xml, right_name)) = (left.key(), right.key());
        scratch.charge(longest + 1)?;
        Ok(left_xml
            .cmp(&right_xml)
            .then_with(|| left_name.cmp(right_name)))
    })?;
    for attribute in attributes.iter() {
        // Escaping scans the whole value, so its work is charged first.
        budget.node_filter.charge(attribute.value.len())?;
        write_attribute(output, attribute.prefix, attribute.name, attribute.value)?;
    }
    output.write_all(b">")?;
    Ok(default)
}

/// Writes ` prefix:name="value"` with the value escaped as canonical XML
/// escapes an attribute value (C14N 1.0 section 2.2, "Attribute Nodes").
/// <https://www.w3.org/TR/2001/REC-xml-c14n-20010315#ProcessingModel>
fn write_attribute<B: crate::c14n::scratch::Bytes>(
    output: &mut Output<'_, B>,
    prefix: Option<&str>,
    name: &str,
    value: &str,
) -> Result<(), TransformError> {
    output.write_all(b" ")?;
    if let Some(prefix) = prefix {
        output.write_all(prefix.as_bytes())?;
        output.write_all(b":")?;
    }
    output.write_all(name.as_bytes())?;
    output.write_all(b"=\"")?;
    let mut plain = 0;
    for (at, byte) in value.bytes().enumerate() {
        let escaped: &[u8] = match byte {
            b'&' => b"&amp;",
            b'<' => b"&lt;",
            b'"' => b"&quot;",
            b'\t' => b"&#x9;",
            b'\n' => b"&#xA;",
            b'\r' => b"&#xD;",
            _ => continue,
        };
        output.write_all(&value.as_bytes()[plain..at])?;
        output.write_all(escaped)?;
        plain = at + 1;
    }
    output.write_all(&value.as_bytes()[plain..])?;
    output.write_all(b"\"")
}
