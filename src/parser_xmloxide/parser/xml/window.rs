//! Parses a document that arrives in windows, with the grammar, the checks
//! and the limits of the whole-document parse.
//!
//! [`ConstructScanner`] finds how much of the text at hand ends between two
//! constructs, and [`WindowParser`] parses exactly that much. The scanner only
//! delimits: whatever it passes on, the parser accepts or refuses.

use super::{
    LimitCounter, NameStorage, NodeKind, OpenElement, ParseError, ParseLimits, ParseOptions, Span,
    Tree, Values, XmlParser,
};
use crate::parser_xmloxide::parser::input::{CDATA_START, parse_cdata_piece};
use crate::xml::dom::ParseError as TreeError;

/// Where the parse stands between two constructs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Nothing but, possibly, white space has been read.
    Start { after_space: bool },
    /// Before the document element.
    Prolog,
    /// Inside the document element.
    Content,
    /// Inside a CDATA section of the document element.
    CharacterDataSection,
    /// After the document element.
    Epilogue,
}

/// A parser between two windows of its document.
pub(crate) struct WindowParser<S: NameStorage, T: Tree<S>> {
    parser: XmlParser<'static, S, T>,
    open: S::Values<OpenElement<T::Node>>,
    stage: Stage,
}

impl<S: NameStorage, T: Tree<S>> WindowParser<S, T> {
    /// A parser that reports a document to `tree`, refusing it at the first
    /// of `limits` it passes.
    pub(crate) fn new(
        options: &ParseOptions,
        limits: ParseLimits,
        storage: S,
        tree: T,
    ) -> Result<Self, ParseError<S>> {
        debug_assert!(!options.recover, "a window is not read again to recover");
        let mut parser = XmlParser::with_tree("", options, storage, tree)?;
        parser.limits = Some(LimitCounter::new(limits, storage)?);
        Ok(Self {
            parser,
            open: storage.values(0)?,
            stage: Stage::Start { after_space: false },
        })
    }

    /// Parses `window`, which ends between two constructs unless it is the
    /// `last`, and calls `completed` with the tree and the document offset
    /// after each construct has been parsed.
    pub(crate) fn read(
        self,
        window: &str,
        last: bool,
        mut completed: impl FnMut(&mut T, u64) -> Result<(), TreeError>,
    ) -> Result<Self, ParseError<S>> {
        let Self {
            parser,
            mut open,
            mut stage,
        } = self;
        let mut parser = parser.over(window);
        while !parser.input.at_end() {
            parser.step(&mut stage, &mut open, last)?;
            completed(&mut parser.doc, parser.input.offset())?;
        }
        if last {
            let missing = match stage {
                Stage::Start { .. } | Stage::Prolog => Some("missing root element"),
                Stage::Content => Some("unexpected end of input in element content"),
                Stage::CharacterDataSection => Some("unexpected end of input in CDATA section"),
                Stage::Epilogue => None,
            };
            if let Some(missing) = missing {
                return Err(parser.input.fatal(missing));
            }
        }
        Ok(Self {
            parser: parser.over(""),
            open,
            stage,
        })
    }
}

impl<S: NameStorage, T: Tree<S>> XmlParser<'_, S, T> {
    /// This parser moved on to `window`, the text after what it has read.
    fn over(self, window: &str) -> XmlParser<'_, S, T> {
        XmlParser {
            input: self.input.over(window),
            doc: self.doc,
            options: self.options,
            ns: self.ns,
            attr_types: self.attr_types,
            attr_defaults: self.attr_defaults,
            storage: self.storage,
            input_size: self.input_size,
            expansion_size: self.expansion_size,
            entity_depth: self.entity_depth,
            source_line_ends: self.source_line_ends,
            limits: self.limits,
            attributes: self.attributes,
        }
    }

    /// Parses the next construct, or moves to the next stage.
    fn step(
        &mut self,
        stage: &mut Stage,
        open: &mut S::Values<OpenElement<T::Node>>,
        last: bool,
    ) -> Result<(), ParseError<S>> {
        match *stage {
            Stage::Start { after_space } => {
                if self.parse_document_start(after_space)? {
                    *stage = Stage::Start { after_space: true };
                } else {
                    *stage = Stage::Prolog;
                }
            }
            Stage::Prolog => {
                let root = self.doc.root();
                let start = self.input.pos();
                self.parse_misc_item(root)?;
                if self.input.pos() != start {
                    // White space ends a step of its own, so that the document
                    // element starts at its tag.
                    return Ok(());
                }
                if self.input.looking_at(b"<!DOCTYPE") {
                    // Attribute defaults, entities and declared IDs change the
                    // content, so a document that declares a type is not read
                    // in windows.
                    return Err(TreeError::DtdDetected.into());
                }
                if !self.at_start_tag() {
                    return Err(self.input.fatal("missing root element"));
                }
                let (element, scope) = self.parse_element_start(root)?;
                *stage = Stage::Epilogue;
                if let Some(scope) = scope {
                    open.push((element, scope))?;
                    *stage = Stage::Content;
                }
            }
            Stage::Content if self.input.looking_at(CDATA_START) => {
                self.input.expect_str(CDATA_START)?;
                self.limit(LimitCounter::character_data)?;
                *stage = Stage::CharacterDataSection;
            }
            Stage::Content => {
                let innermost = *open.last().expect("content is inside an open element");
                self.parse_content_item(innermost, open)?;
                if open.is_empty() {
                    *stage = Stage::Epilogue;
                }
            }
            Stage::CharacterDataSection => {
                let start = self.input.pos();
                let (content, ended) = parse_cdata_piece(&mut self.input, !last)?;
                if !content.is_empty() {
                    let (element, _) = *open.last().expect("content is inside an open element");
                    let content = self.input_text(content)?;
                    self.doc.push(
                        element,
                        NodeKind::CData { content },
                        Span::source(start..self.input.pos()),
                    )?;
                }
                if ended {
                    *stage = Stage::Content;
                }
            }
            Stage::Epilogue => {
                let root = self.doc.root();
                if !self.parse_misc_item(root)? && !self.input.at_end() {
                    return Err(self.input.fatal("content after document element"));
                }
            }
        }
        Ok(())
    }
}

/// What the scanner is inside of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Construct {
    CharacterData,
    /// After a `<`, before what follows it is known.
    Markup,
    Tag {
        quote: Option<u8>,
    },
    Comment,
    ProcessingInstruction,
    CharacterDataSection,
    Reference,
    /// A construct no document this mode reads can hold: the parser gets
    /// everything and refuses it.
    Refused,
}

/// Finds where the constructs of a document end, for text that grows at its
/// end and is dropped at its start. No byte is scanned twice, whatever pieces
/// the text arrives in.
pub(crate) struct ConstructScanner {
    construct: Construct,
    /// Where the construct starts, and how far the text has been scanned.
    start: usize,
    scanned: usize,
    /// The most bytes one tag, comment, processing instruction or reference
    /// may have. Character data is read in pieces and needs no bound.
    maximum: usize,
    passed_maximum: bool,
}

impl ConstructScanner {
    pub(crate) fn new(maximum: usize) -> Self {
        Self {
            construct: Construct::CharacterData,
            start: 0,
            scanned: 0,
            maximum,
            passed_maximum: false,
        }
    }

    /// Whether the construct after the text passed on is longer than allowed.
    pub(crate) fn passed_maximum(&self) -> bool {
        self.passed_maximum
    }

    /// How much of `text` ends between two constructs or within character
    /// data, at a place where the parse of the rest cannot depend on it.
    pub(crate) fn complete(&mut self, text: &[u8]) -> usize {
        while !self.passed_maximum && self.advance(text) {}
        if self.construct == Construct::Refused {
            return text.len();
        }
        self.start
    }

    /// The first `length` bytes of the text were dropped.
    pub(crate) fn dropped(&mut self, length: usize) {
        // `complete` returned at most `start`, unless the construct is one the
        // parser refuses, after which nothing is read.
        debug_assert!(length <= self.start && self.start <= self.scanned);
        self.start -= length;
        self.scanned -= length;
    }

    /// Scans to the end of the construct, `false` when it is not at hand.
    fn advance(&mut self, text: &[u8]) -> bool {
        let rest = &text[self.scanned..];
        match self.construct {
            Construct::CharacterData => {
                let Some(length) = rest.iter().position(|byte| matches!(byte, b'<' | b'&')) else {
                    self.scanned = text.len();
                    self.start = self.scanned - undecided_tail(&text[self.start..]);
                    return false;
                };
                self.start = self.scanned + length;
                self.scanned = self.start + 1;
                self.construct = if rest[length] == b'<' {
                    Construct::Markup
                } else {
                    Construct::Reference
                };
                true
            }
            Construct::Markup => self.name_markup(&text[self.start..]),
            Construct::Tag { mut quote } => {
                // An attribute value may hold `>`, which ends the tag only
                // outside quotes (XML 1.0 productions 10, 40 and 44).
                let end = rest.iter().position(|&byte| {
                    if let Some(mark) = quote {
                        if byte == mark {
                            quote = None;
                        }
                        return false;
                    }
                    if matches!(byte, b'"' | b'\'') {
                        quote = Some(byte);
                    }
                    byte == b'>'
                });
                self.construct = Construct::Tag { quote };
                self.finish(text, end.map(|end| self.scanned + end + 1), 0)
            }
            Construct::Comment => {
                let end = find(rest, b"-->").map(|end| self.scanned + end + 3);
                self.finish(text, end, 2)
            }
            Construct::ProcessingInstruction => {
                let end = find(rest, b"?>").map(|end| self.scanned + end + 2);
                self.finish(text, end, 1)
            }
            Construct::CharacterDataSection => {
                if let Some(end) = find(rest, b"]]>") {
                    self.start = self.scanned + end + 3;
                    self.scanned = self.start;
                    self.construct = Construct::CharacterData;
                    return true;
                }
                self.start = text.len() - undecided_tail(&text[self.start..]);
                self.scanned = self.start;
                false
            }
            Construct::Reference => {
                let end = rest.iter().position(|byte| {
                    matches!(byte, b';' | b'<' | b'&' | b' ' | b'\t' | b'\r' | b'\n')
                });
                // No reference holds any of the others (XML 1.0 productions
                // 66 and 68).
                if let Some(end) = end
                    && rest[end] != b';'
                {
                    self.construct = Construct::Refused;
                    return false;
                }
                self.finish(text, end.map(|end| self.scanned + end + 1), 0)
            }
            Construct::Refused => false,
        }
    }

    /// Tells the kind of the markup that `markup` starts with.
    fn name_markup(&mut self, markup: &[u8]) -> bool {
        const COMMENT_START: &[u8] = b"<!--";
        let (construct, opening) = match markup.get(1) {
            None => return false,
            Some(b'?') => (Construct::ProcessingInstruction, 2),
            Some(b'!') if markup.starts_with(COMMENT_START) => {
                (Construct::Comment, COMMENT_START.len())
            }
            Some(b'!') if markup.starts_with(CDATA_START) => {
                // The section is read in pieces, so its start stands alone.
                self.start += CDATA_START.len();
                self.scanned = self.start;
                self.construct = Construct::CharacterDataSection;
                return true;
            }
            Some(b'!') => {
                let undecided = [COMMENT_START, CDATA_START, b"<!DOCTYPE"]
                    .iter()
                    .any(|opening| opening.len() > markup.len() && opening.starts_with(markup));
                if undecided {
                    return false;
                }
                (Construct::Refused, 2)
            }
            Some(_) => (Construct::Tag { quote: None }, 1),
        };
        self.construct = construct;
        self.scanned = self.start + opening;
        true
    }

    /// Ends the construct at `end`, or keeps its last `overlap` bytes to scan
    /// again, since its delimiter may start in them.
    fn finish(&mut self, text: &[u8], end: Option<usize>, overlap: usize) -> bool {
        self.passed_maximum = end.unwrap_or(text.len()) - self.start > self.maximum;
        if self.passed_maximum {
            return false;
        }
        match end {
            Some(end) => {
                self.start = end;
                self.scanned = end;
                self.construct = Construct::CharacterData;
            }
            None => self.scanned = self.scanned.max(text.len().saturating_sub(overlap)),
        }
        end.is_some()
    }
}

/// The bytes at the end of character data whose reading depends on what comes
/// next: a CR, which may start a CR LF pair (XML 1.0 section 2.11), or a `]`
/// or `]]`, which may start `]]>` (section 2.4).
fn undecided_tail(data: &[u8]) -> usize {
    if data.last() == Some(&b'\r') {
        return 1;
    }
    data.iter()
        .rev()
        .take(2)
        .take_while(|byte| **byte == b']')
        .count()
}

fn find(text: &[u8], delimiter: &[u8]) -> Option<usize> {
    text.windows(delimiter.len())
        .position(|window| window == delimiter)
}

#[cfg(test)]
mod tests;
