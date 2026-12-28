//! Reports a document's constructs in order as its characters arrive, with
//! the names, values and namespaces the semantic tree gives them.

use alloc::{collections::VecDeque, string::String, vec::Vec};
use core::ops::Range;

use super::decode::Units;
use crate::parser_xmloxide::error::ParseDiagnostic;
use crate::parser_xmloxide::parser::{ConstructScanner, PushedElement, Span, Tree, WindowParser};
use crate::parser_xmloxide::tree::{Attribute, NodeKind};
use crate::xml::dom::storage::{Native, SharedText, Storage as _};
use crate::xml::dom::{ParseError, ParseLimits, namespace_declaration, native_failure};

const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

/// What one construct adds to the content a tree would hold.
#[derive(Debug)]
pub(crate) enum Event {
    Start(Element),
    /// The end of the innermost open element.
    End,
    /// Character data inside the document element. Adjacent pieces are one
    /// text node.
    Text(String),
    Comment(String),
    ProcessingInstruction {
        target: String,
        value: Option<String>,
    },
    /// Nothing: the XML declaration, white space outside the document element
    /// or a delimiter of a CDATA section.
    Nothing,
}

/// A start tag, with its attributes and namespace declarations as written.
#[derive(Debug)]
pub(crate) struct Element {
    pub(crate) name: String,
    pub(crate) prefix: Option<String>,
    pub(crate) namespace: Option<SharedText>,
    written: Vec<Attribute>,
}

impl Element {
    /// The attributes that declare no namespace, in document order.
    pub(crate) fn attributes(&self) -> impl Iterator<Item = &Attribute> {
        self.written
            .iter()
            .filter(|attribute| namespace_declaration(attribute).is_none())
    }

    /// The prefix, empty for the default namespace, and the name of each
    /// namespace declared here; an empty name undeclares the default one.
    pub(crate) fn declarations(&self) -> impl Iterator<Item = (&str, &str)> {
        self.written.iter().filter_map(|attribute| {
            let declared = namespace_declaration(attribute)?;
            Some((
                declared.prefix().unwrap_or_default(),
                attribute.value.as_str(),
            ))
        })
    }
}

/// An event and where it lies in the document. Every item starts where the
/// one before it ends.
#[derive(Debug)]
pub(crate) struct Item {
    pub(crate) event: Event,
    /// The construct in the decoded text. An empty-element tag is its start;
    /// its end is empty.
    pub(crate) text: Range<u64>,
    /// The construct in the bytes of the document.
    pub(crate) bytes: Range<u64>,
}

/// Where the characters of a document come from.
pub(crate) trait Characters {
    type Error;

    /// Appends the characters that come next to `text`. Returns whether they
    /// are the last.
    fn more(&mut self, text: &mut String) -> Result<bool, Self::Error>;

    /// The bytes before the first character and the width of the characters,
    /// once text has been appended.
    fn layout(&self) -> Option<(usize, Units)>;

    /// Takes note that every item before the byte `end` of the document was
    /// handed out, and the ones handed out were dealt with.
    #[cfg(feature = "xmldsig-sign")]
    fn passed(&mut self, _end: u64) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Takes note that the bytes of the document from `place`, which was not
    /// passed yet, are replaced.
    #[cfg(feature = "xmldsig-sign")]
    fn replaced_from(&mut self, _place: u64) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Takes note that the operation holds `bytes` more of what is replaced.
    #[cfg(feature = "xmlenc")]
    fn holds_replaced(&mut self, _bytes: usize) -> Result<(), Self::Error> {
        Ok(())
    }

    /// Takes note that the replaced bytes end at `end`, which was not passed
    /// yet.
    #[cfg(feature = "xmldsig-sign")]
    fn replaced_to(&mut self, _end: u64) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Why a document could not be read to its end.
#[derive(Debug, PartialEq)]
pub(crate) enum Failure<E> {
    Characters(E),
    /// One construct other than character data is longer than allowed.
    Markup,
    Document(ParseError),
}

/// A place between two constructs.
#[derive(Clone, Copy, Debug, Default)]
struct Position {
    text: u64,
    bytes: u64,
}

impl Position {
    /// The place after `passed`, which starts here.
    fn after(self, passed: &str, units: Units) -> Self {
        Self {
            text: self.text + passed.len() as u64,
            bytes: self.bytes + units.width(passed),
        }
    }
}

/// Whether a reader that holds at most `max_markup` bytes of one construct
/// reads all constructs of `markup`, which starts and ends between two.
#[cfg(feature = "xmldsig-sign")]
pub(crate) fn holds_markup(markup: &str, max_markup: usize) -> bool {
    let mut scanner = ConstructScanner::new(max_markup);
    scanner.complete(markup.as_bytes());
    !scanner.passed_maximum()
}

/// Reads one document.
pub(crate) struct EventReader<C: Characters> {
    characters: C,
    /// Absent once the document has ended or was refused.
    parser: Option<WindowParser<Native, Events>>,
    scanner: ConstructScanner,
    /// The window: its first `parsed` bytes were parsed and end at `end`.
    text: String,
    parsed: usize,
    end: Position,
    units: Units,
    queue: VecDeque<Item>,
    /// Reported after the events that precede it.
    failure: Option<Failure<C::Error>>,
}

impl<C: Characters> EventReader<C> {
    /// A reader that holds at most `max_markup` bytes of one construct.
    pub(crate) fn new(
        characters: C,
        limits: ParseLimits,
        max_markup: usize,
    ) -> Result<Self, ParseError> {
        let parser = WindowParser::new(
            &crate::xml::dom::xmloxide_parse_options(),
            limits,
            Native,
            Events::default(),
        )
        .map_err(native_failure)?;
        Ok(Self {
            characters,
            parser: Some(parser),
            scanner: ConstructScanner::new(max_markup),
            text: String::new(),
            parsed: 0,
            end: Position::default(),
            units: Units::Utf8,
            queue: VecDeque::new(),
            failure: None,
        })
    }

    /// The next item, `None` after the last one of a whole document. Nothing
    /// may be read after a failure.
    pub(crate) fn next(&mut self) -> Result<Option<Item>, Failure<C::Error>> {
        loop {
            if let Some(item) = self.queue.pop_front() {
                return Ok(Some(item));
            }
            if let Some(failure) = self.failure.take() {
                return Err(failure);
            }
            let Some(parser) = self.parser.take() else {
                return Ok(None);
            };
            match self.fill(parser) {
                Ok(parser) => self.parser = parser,
                Err(failure) => self.failure = Some(failure),
            }
        }
    }

    /// What supplies the characters.
    pub(crate) fn characters_mut(&mut self) -> &mut C {
        &mut self.characters
    }

    /// What supplied the characters.
    pub(crate) fn into_characters(self) -> C {
        self.characters
    }

    /// The construct of `item`, the last one returned.
    pub(crate) fn text_of(&self, item: &Item) -> &str {
        // The window an item was parsed from stays until the item after the
        // last of the window is asked for.
        let start = self.end.text - self.parsed as u64;
        &self.text[within(start, item.text.start)..within(start, item.text.end)]
    }

    /// Takes more characters and parses what they complete. Returns the
    /// parser unless the document has ended.
    fn fill(
        &mut self,
        parser: WindowParser<Native, Events>,
    ) -> Result<Option<WindowParser<Native, Events>>, Failure<C::Error>> {
        self.text.drain(..self.parsed);
        self.scanner.dropped(self.parsed);
        self.parsed = 0;

        #[cfg(feature = "xmldsig-sign")]
        self.characters
            .passed(self.end.bytes)
            .map_err(Failure::Characters)?;
        let last = self
            .characters
            .more(&mut self.text)
            .map_err(Failure::Characters)?;
        if self.end.text == 0
            && let Some((before, units)) = self.characters.layout()
        {
            self.end.bytes = before as u64;
            self.units = units;
        }
        let mut length = self.scanner.complete(self.text.as_bytes());
        let too_long = self.scanner.passed_maximum();
        let last = last && !too_long;
        if last {
            length = self.text.len();
        }
        let window = &self.text[..length];
        let start = self.end.text;
        let mut end = self.end;
        let queue = &mut self.queue;
        let parsed = parser.read(window, last, |events, offset| {
            let mut from = end;
            if offset == from.text {
                // The parser only moved on to the next part of the document.
                return Ok(());
            }
            let passed = &window[within(start, from.text)..within(start, offset)];
            end = from.after(passed, self.units);
            if events.completed.is_empty() {
                events.completed.push(Event::Nothing);
            }
            for event in events.completed.drain(..) {
                queue.push_back(Item {
                    event,
                    text: from.text..end.text,
                    bytes: from.bytes..end.bytes,
                });
                from = end;
            }
            Ok(())
        });
        self.parsed = within(start, end.text);
        self.end = end;
        let parser = parsed.map_err(|error| Failure::Document(native_failure(error)))?;
        if too_long {
            return Err(Failure::Markup);
        }
        Ok((!last).then_some(parser))
    }
}

/// The place in a window that starts at `start` of the document `offset`.
fn within(start: u64, offset: u64) -> usize {
    usize::try_from(offset - start).expect("a window is shorter than memory")
}

/// The tree the parser reports to: it holds the names of the open elements,
/// and the events of the construct being parsed.
#[derive(Default)]
struct Events {
    completed: Vec<Event>,
    /// The prefixes and local names of the open elements, one after another.
    names: String,
    /// Where each open element's prefix and local name start.
    open: Vec<(usize, usize)>,
}

impl Events {
    fn start(&mut self, element: NodeKind) -> Result<usize, ParseError> {
        let NodeKind::Element {
            name,
            prefix,
            namespace,
            attributes: mut written,
        } = element
        else {
            unreachable!("an element starts with a start tag");
        };
        for attribute in &mut written {
            // xml:id section 4 normalizes the value in the infoset, before
            // canonicalization and ID lookup.
            // https://www.w3.org/TR/2005/REC-xml-id-20050909/#processing
            if attribute.name == "id" && attribute.namespace.as_deref() == Some(XML_NAMESPACE) {
                Native.normalize_id(&mut attribute.value)?;
            }
        }
        let start = self.names.len();
        self.names.push_str(prefix.as_deref().unwrap_or_default());
        self.open.push((start, self.names.len()));
        self.names.push_str(&name);
        self.completed.push(Event::Start(Element {
            name,
            prefix,
            namespace: namespace.filter(|uri| !uri.is_empty()),
            written,
        }));
        Ok(self.open.len())
    }
}

/// Nodes are nesting levels: the document is 0, its element 1.
impl Tree<Native> for Events {
    type Node = usize;
    type Base = Self;
    const DOCTYPE: bool = false;

    fn root(&self) -> usize {
        0
    }
    fn base(&mut self) -> &mut Self {
        self
    }
    fn expansion(&self) -> Option<Range<usize>> {
        None
    }
    fn declaration(&mut self, _: String, _: Option<String>, _: Option<bool>) {}
    fn push(&mut self, parent: usize, kind: NodeKind, _: Span) -> Result<usize, ParseError> {
        self.completed.push(match kind {
            kind @ NodeKind::Element { .. } => return self.start(kind),
            // White space outside the document element is no content.
            NodeKind::Text { content }
                if parent == 0 && content.chars().all(char::is_whitespace) =>
            {
                return Ok(parent);
            }
            NodeKind::Text { content } | NodeKind::CData { content } => Event::Text(content),
            NodeKind::Comment { content } => Event::Comment(content),
            NodeKind::ProcessingInstruction { target, data } => Event::ProcessingInstruction {
                target,
                value: data,
            },
            // The replacement text follows as character data.
            NodeKind::EntityRef { .. } | NodeKind::Document | NodeKind::DocumentType { .. } => {
                return Ok(parent);
            }
        });
        Ok(parent)
    }
    fn push_element(
        &mut self,
        _: usize,
        element: NodeKind,
        _: Span,
    ) -> Result<PushedElement<usize, Native>, ParseError> {
        // The event keeps the attribute list.
        Ok((self.start(element)?, None))
    }
    fn element_name(&self, element: usize) -> (Option<&str>, &str) {
        let (prefix, name) = self.open[element - 1];
        let end = self
            .open
            .get(element)
            .map_or(self.names.len(), |next| next.0);
        let written = &self.names[prefix..name];
        (
            (!written.is_empty()).then_some(written),
            &self.names[name..end],
        )
    }
    fn end_element(&mut self, element: usize, _: Option<usize>) {
        debug_assert_eq!(element, self.open.len(), "the innermost element ends");
        if let Some((start, _)) = self.open.pop() {
            self.names.truncate(start);
        }
        self.completed.push(Event::End);
    }
    fn finish(&mut self, _: Vec<ParseDiagnostic>) {}
}

#[cfg(all(test, feature = "std"))]
mod tests;
