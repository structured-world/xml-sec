//! Decodes a document that arrives in pieces, with the encoding selection and
//! the checks of the whole-document decoder.

#[cfg(feature = "xmldsig-sign")]
use alloc::borrow::Cow;
use alloc::{string::String, vec::Vec};

use crate::xml_input_shared::{
    EncodingSelection, Error, NativeStorage, SelectedEncoding, is_xml_s_byte,
};

/// Why the bytes of a document are not read in pieces.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// The whole-document decoder refuses them too.
    Input(Error),
    /// Only UTF-8 and UTF-16 are decoded in pieces.
    Encoding(&'static str),
    /// The declaration has not ended within the longest markup allowed.
    Declaration,
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Input(error)
    }
}

/// How many bytes one character of a document takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Units {
    Utf8,
    Utf16,
}

impl Units {
    /// How many bytes of the document `text` takes.
    pub(crate) fn width(self, text: &str) -> u64 {
        let width = match self {
            Self::Utf8 => text.len(),
            Self::Utf16 => 2 * text.encode_utf16().count(),
        };
        width as u64
    }
}

enum Stage {
    /// Collecting the bytes the encoding is selected from.
    Head(Vec<u8>),
    /// The encoding is selected; the text held may still be an incomplete
    /// declaration, which has not been checked against it.
    Declaration(Selected, String),
    Body(Selected),
}

struct Selected {
    selection: EncodingSelection,
    units: Units,
    decoder: encoding_rs::Decoder,
    /// Whether an odd number of bytes has been decoded.
    odd: bool,
}

/// How much of a document is taken at once while its declaration may still be
/// open, so that a long first piece holds back no more than the limit.
const HEAD_PIECE: usize = 1024;

/// A decoder of one document.
pub(crate) struct Decoder {
    stage: Stage,
    end: DeclarationEnd,
}

impl Decoder {
    /// A decoder that holds back a declaration of at most `maximum` bytes.
    pub(crate) fn new(maximum: usize) -> Self {
        Self {
            stage: Stage::Head(Vec::new()),
            end: DeclarationEnd {
                maximum,
                searched: 0,
            },
        }
    }

    /// The bytes before the first character and the width of the characters,
    /// once text has been returned.
    pub(crate) fn layout(&self) -> Option<(usize, Units)> {
        match &self.stage {
            Stage::Body(selected) => Some((selected.selection.bom_len(), selected.units)),
            Stage::Head(_) | Stage::Declaration(..) => None,
        }
    }

    /// `text` in the encoding of the document, of which text was returned.
    #[cfg(feature = "xmldsig-sign")]
    pub(crate) fn encode<'t>(&self, text: &'t str) -> Cow<'t, [u8]> {
        let Stage::Body(selected) = &self.stage else {
            unreachable!("the encoding is known once text was returned");
        };
        let encoding = selected.decoder.encoding();
        if encoding == encoding_rs::UTF_16LE {
            text.encode_utf16().flat_map(u16::to_le_bytes).collect()
        } else if encoding == encoding_rs::UTF_16BE {
            text.encode_utf16().flat_map(u16::to_be_bytes).collect()
        } else {
            Cow::Borrowed(text.as_bytes())
        }
    }

    /// Appends the characters of `bytes` to `text`; `last` ends the document.
    pub(crate) fn decode(
        &mut self,
        mut bytes: &[u8],
        last: bool,
        text: &mut String,
    ) -> Result<(), Refusal> {
        loop {
            if let Stage::Body(selected) = &mut self.stage {
                return selected.decode(bytes, last, text);
            }
            let (piece, rest) = bytes.split_at(bytes.len().min(HEAD_PIECE));
            self.begin(piece, last && rest.is_empty(), text)?;
            if rest.is_empty() {
                return Ok(());
            }
            bytes = rest;
        }
    }

    /// Selects the encoding and checks the declaration, both once.
    #[cold]
    fn begin(&mut self, bytes: &[u8], last: bool, text: &mut String) -> Result<(), Refusal> {
        if let Stage::Head(head) = &mut self.stage {
            head.extend_from_slice(bytes);
            // The signature must be whole, and so must the declaration of an
            // ASCII-compatible document.
            if !last && (head.len() < 4 || !self.end.is_known(without_signature(head))?) {
                return Ok(());
            }
            let mut selected = Selected::from_head(head)?;
            let mut decoded = String::new();
            selected.decode(&head[selected.selection.bom_len()..], last, &mut decoded)?;
            self.stage = Stage::Declaration(selected, decoded);
            self.end.searched = 0;
        } else if let Stage::Declaration(selected, decoded) = &mut self.stage {
            selected.decode(bytes, last, decoded)?;
        }
        let Stage::Declaration(selected, decoded) = &mut self.stage else {
            unreachable!("the head was just selected from");
        };
        if !last && !self.end.is_known(decoded.as_bytes())? {
            return Ok(());
        }
        selected
            .selection
            .check_declaration(decoded, &|_, _| Ok(()), &NativeStorage)?;
        text.push_str(decoded);
        let stage = core::mem::replace(&mut self.stage, Stage::Head(Vec::new()));
        if let Stage::Declaration(selected, _) = stage {
            self.stage = Stage::Body(selected);
        }
        Ok(())
    }
}

impl Selected {
    fn from_head(head: &[u8]) -> Result<Self, Refusal> {
        let selection = EncodingSelection::from_head(head, None, &|_, _| Ok(()), &NativeStorage)?;
        let (encoding, units) = match selection.selected {
            SelectedEncoding::Standard(encoding) if encoding == encoding_rs::UTF_8 => {
                (encoding, Units::Utf8)
            }
            SelectedEncoding::Standard(encoding)
                if encoding == encoding_rs::UTF_16LE || encoding == encoding_rs::UTF_16BE =>
            {
                (encoding, Units::Utf16)
            }
            other => return Err(Refusal::Encoding(other.name())),
        };
        Ok(Self {
            selection,
            units,
            decoder: encoding.new_decoder_without_bom_handling(),
            odd: false,
        })
    }

    fn decode(&mut self, bytes: &[u8], last: bool, text: &mut String) -> Result<(), Refusal> {
        let name = self.decoder.encoding().name();
        self.odd ^= !bytes.len().is_multiple_of(2);
        if last && self.odd && self.units == Units::Utf16 {
            return Err(Error::InvalidUtf16Length(name).into());
        }
        let capacity = self
            .decoder
            .max_utf8_buffer_length_without_replacement(bytes.len())
            .expect("a window of a document is far shorter than the address space");
        text.reserve(capacity);
        let (result, read) = self
            .decoder
            .decode_to_string_without_replacement(bytes, text, last);
        match result {
            encoding_rs::DecoderResult::InputEmpty => {
                debug_assert_eq!(read, bytes.len());
                Ok(())
            }
            encoding_rs::DecoderResult::Malformed(..) => Err(Error::InvalidBytes(name).into()),
            encoding_rs::DecoderResult::OutputFull => {
                unreachable!("the longest output was reserved")
            }
        }
    }
}

/// Looks for the end of a declaration in text that grows, reading no byte of
/// it twice.
struct DeclarationEnd {
    /// The most bytes a declaration may have.
    maximum: usize,
    searched: usize,
}

impl DeclarationEnd {
    /// Whether `text` starts with a whole declaration, or with none.
    fn is_known(&mut self, text: &[u8]) -> Result<bool, Refusal> {
        const START: &[u8] = b"<?xml";
        let Some(&byte) = text.get(START.len()) else {
            return Ok(!START.starts_with(text));
        };
        if !(text.starts_with(START) && is_xml_s_byte(byte)) {
            return Ok(true);
        }
        // The delimiter may have been cut after its first byte.
        let from = self.searched.max(1) - 1;
        if text[from..].windows(2).any(|pair| pair == b"?>") {
            return Ok(true);
        }
        if text.len() > self.maximum {
            return Err(Refusal::Declaration);
        }
        self.searched = text.len();
        Ok(false)
    }
}

fn without_signature(head: &[u8]) -> &[u8] {
    head.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(head)
}

#[cfg(all(test, feature = "std"))]
mod tests;
