//! The reading of the document, and the plaintext that comes of it.

use core::ops::Range;
use std::{string::String, vec::Vec};

use super::super::{
    CandidateFailure, ContentAcceptance, ContentOctets, DecryptContext, DecryptedContent,
    DecryptionInput, DecryptionOperationBudgets, HeldDocument, XmlEncError,
    map_data_decryption_error, nothing_stored, prepare_document_replacement, replacement_type,
    validate_plaintext_len,
};
use super::cipher_value::{CipherValue, Ended};
use super::plaintext::{self, PlaintextText};
use super::scan::Scan;
use super::{EncryptedDataSelection, StreamedDecryption};
use crate::document::{ReplacementShape, XmlDocument, XmlDocumentError, XmlParseWorkBudget};
use crate::provider::RecoveredContentKey;
use crate::xml::stream::{Decoder, Units};
use crate::xmldsig::streamed::copying::{Copying, ReadyCopy};
use crate::xmldsig::streamed::error::StreamingError;
use crate::xmldsig::streamed::operation::Operation;
use crate::xmldsig::streamed::record::{Lent, RecordWriter, Sealed, Store, StoredPart, Stores};
use crate::xmldsig::streamed::storage::DecryptionStorage;
use crate::xmldsig::streamed::{StreamedEdit, StreamedInput, StreamedOutput};
use crate::xmldsig::transforms::ReferenceDigestError;
use crate::xmlenc::{ChaChaParametersRef, DataEncryptionAlgorithm, EncryptedDataType};

pub(super) fn decrypt<'s>(
    ctx: &'s DecryptContext<'_>,
    input: StreamedInput<'s>,
    selection: EncryptedDataSelection<'_>,
    output: StreamedOutput<'s>,
    storage: Option<DecryptionStorage<'s>>,
) -> Result<StreamedDecryption, XmlEncError> {
    let resources = &ctx.policy.resources;
    let operation = Operation::new(ctx.provider, resources, ctx.policy.xml, ctx.xml_backend)?;
    // The plaintext may not be written before the whole document was accepted.
    let mut copying = Copying::of(output, resources.max_streamed_prefix_bytes, None);
    let mut ciphertext = CipherValue::held(resources.max_streamed_prefix_bytes);
    let mut workspace = None;
    if let Some(storage) = storage {
        let stores = Stores::emptied(storage, resources)?;
        let writer = |store| RecordWriter::begin(store, ctx.provider, operation.work());
        ciphertext = CipherValue::stored(
            writer(stores.ciphertext)?,
            resources.max_encryption_plaintext_bytes,
        );
        if let Some(copy) = copying {
            copying = Some(copy.with_rest(writer(stores.rest)?));
        }
        workspace = Some(stores.plaintext);
    }
    let text = operation.begin(input, false)?.copied(copying);
    let scanned =
        Scan::new(selection, ctx.id_attributes, resources, ciphertext).read(&operation, text)?;
    // What follows the plaintext is ready before a key is asked for.
    let read = scanned.read;
    let copy = read.copying.map(Copying::ready).transpose()?;
    let (_, units) = read
        .decoder
        .layout()
        .expect("the encoding is known once a document was read");

    let budgets = DecryptionOperationBudgets::from_policy(&ctx.policy).streaming(operation.work());
    let document = operation.held_document(scanned.document, &budgets.xml_parse)?;
    let (ciphertext, mut stored) = match (scanned.ciphertext, workspace) {
        (Ended::Held(octets), _) => (ContentOctets::Held(octets), None),
        (Ended::Stored(ciphertext), Some(workspace)) => (
            ContentOctets::Stored(part_length(ciphertext.len())),
            Some(StoredContent {
                ciphertext,
                workspace,
                plaintext: None,
            }),
        ),
        (Ended::Stored(_), None) => unreachable!("the ciphertext is stored beside a workspace"),
    };
    let accepted = document.with_view(|view| {
        let node = view
            .document()
            .descendants()
            .find(|node| node.is_element() && node.range().start == scanned.offset)
            .expect("the small document holds the selected element");
        let length = view.markup(node).len();
        let xml = view.xml();
        let held = HeldDocument::new(view.document(), node.id(), ciphertext);
        ctx.process_accepting(
            DecryptionInput::Held(&held),
            Some((document.identity(), document.generation())),
            false,
            budgets,
            Replacement {
                ctx,
                operation: &operation,
                document: &document,
                target: (view.node_identity(node), length),
                around: (&xml[..scanned.offset], &xml[scanned.offset + length..]),
                wanted: replacement_type(node.attribute("Type")),
                units,
                stored: stored.as_mut(),
            },
        )
    })?;

    let mut release = Release {
        operation: &operation,
        decoder: &read.decoder,
        units,
        plaintext: accepted.output,
        workspace: stored.map(|stored| stored.workspace),
    };
    release.admit(read.length, &scanned.element.bytes, copy.as_ref())?;
    let edit = if let Some(mut copy) = copy {
        release.each_piece(|piece| Ok(copy.put(piece)?))?;
        copy.finish()?;
        None
    } else {
        Some(StreamedEdit {
            range: scanned.element.bytes.clone(),
            replacement: release.in_memory(resources.max_resident_plaintext_bytes())?,
            source_length: read.length,
            source_digest: read.digest,
        })
    };
    Ok(StreamedDecryption {
        policy: accepted.operation.audit(ctx.identity.as_ref()),
        element: scanned.element,
        edit,
    })
}

/// The length of a part of a document, whose own length is a `usize`.
fn part_length(length: u64) -> usize {
    usize::try_from(length).expect("a part is no longer than the longest document")
}

/// A ciphertext in storage, and the plaintext of the last key tried.
struct StoredContent<'s> {
    ciphertext: StoredPart<'s>,
    workspace: Store<'s>,
    plaintext: Option<Sealed>,
}

/// A plaintext that fits where the encrypted data stood.
enum Accepted {
    Whole(String),
    /// It is in the workspace, and takes so many bytes in the document.
    Stored(Sealed, u64),
}

/// The place of the encrypted data in the small document.
struct Replacement<'r, 's> {
    ctx: &'r DecryptContext<'r>,
    operation: &'r Operation<'s>,
    document: &'r XmlDocument,
    /// The encrypted data and the length of its markup.
    target: (crate::NodeIdentity, usize),
    /// The document before and after the encrypted data.
    around: (&'r str, &'r str),
    wanted: Option<EncryptedDataType>,
    /// How the document that is read is encoded.
    units: Units,
    stored: Option<&'r mut StoredContent<'s>>,
}

impl ContentAcceptance for Replacement<'_, '_> {
    type Output = Accepted;

    fn whole(
        &mut self,
        content: DecryptedContent,
        parse: &XmlParseWorkBudget,
    ) -> Result<Accepted, XmlEncError> {
        let DecryptedContent::Xml(plaintext) = content else {
            return Err(XmlEncError::ReplacementRequiresXml);
        };
        prepare_document_replacement(
            self.ctx,
            self.document,
            self.target,
            self.wanted.as_ref(),
            &plaintext,
            parse,
        )?;
        Ok(Accepted::Whole(plaintext))
    }

    fn decrypt_stored(
        &mut self,
        key: &RecoveredContentKey,
        algorithm: DataEncryptionAlgorithm,
        parameters: Option<ChaChaParametersRef<'_>>,
    ) -> Result<ContentOctets, CandidateFailure> {
        let stopped = |error: StreamingError| CandidateFailure::AfterDecryption(error.into());
        let stored = self
            .stored
            .as_deref_mut()
            .ok_or_else(|| CandidateFailure::AfterDecryption(nothing_stored()))?;
        let provider = self.ctx.provider;
        let ciphertext_len = part_length(stored.ciphertext.len());
        let workspace = stored.workspace.within();
        let workspace =
            RecordWriter::begin(workspace, provider, self.operation.work()).map_err(stopped)?;
        let mut ciphertext = Lent::new(stored.ciphertext.reading());
        let mut plaintext = Lent::new(workspace);
        let decrypted = key.decrypt_stored(
            provider,
            algorithm,
            parameters,
            &mut ciphertext,
            &mut plaintext,
        );
        // A failure of the storage counts, whatever the provider made of it.
        ciphertext.returned().map_err(stopped)?;
        let plaintext = plaintext.returned().map_err(stopped)?;
        decrypted.map_err(|error| {
            let error = map_data_decryption_error(algorithm, ciphertext_len, error);
            CandidateFailure::NotDecrypted(error)
        })?;
        let plaintext = plaintext.finish().map_err(stopped)?.into_sealed();
        let length = part_length(plaintext.len());
        stored.plaintext = Some(plaintext);
        Ok(ContentOctets::Stored(length))
    }

    fn stored(&mut self) -> Result<Accepted, XmlEncError> {
        let shape = match self.wanted {
            Some(EncryptedDataType::Element) => ReplacementShape::SingleElement,
            Some(EncryptedDataType::Content) => ReplacementShape::Fragment,
            Some(EncryptedDataType::Other(_)) | None => {
                return Err(XmlEncError::ReplacementRequiresXml);
            }
        };
        let stored = self.stored.as_deref_mut().ok_or_else(nothing_stored)?;
        let sealed = stored.plaintext.take().ok_or_else(nothing_stored)?;
        let length = plaintext::check(
            self.operation,
            sealed.reading(stored.workspace.within()),
            self.around,
            shape,
            self.units,
        )?;
        Ok(Accepted::Stored(sealed, length))
    }
}

/// How many bytes of a plaintext in memory are encoded at once. More than one
/// character takes.
const ENCODED_AT_ONCE: usize = 32 * 1024;

/// Gives out an accepted plaintext as the document encodes it.
struct Release<'r, 's> {
    operation: &'r Operation<'s>,
    decoder: &'r Decoder,
    units: Units,
    plaintext: Accepted,
    workspace: Option<Store<'s>>,
}

impl Release<'_, '_> {
    /// Refuses, before any of it is given out, a plaintext that makes a
    /// document that may not be streamed, or that takes more work to write
    /// with the rest of `copy` than is left.
    fn admit(
        &self,
        source_length: u64,
        replaced: &Range<u64>,
        copy: Option<&ReadyCopy<'_>>,
    ) -> Result<(), XmlEncError> {
        let (length, reading) = match &self.plaintext {
            Accepted::Whole(plaintext) => {
                self.operation.admit_markup(plaintext)?;
                (self.units.width(plaintext), plaintext.len() as u64)
            }
            Accepted::Stored(sealed, length) => (*length, sealed.reading_work() + sealed.len()),
        };
        self.operation
            .admit_edited(source_length, replaced, length)?;
        let finishing = copy.map_or(0, ReadyCopy::finishing_work);
        Ok(self.operation.work().admit(reading + finishing)?)
    }

    /// Takes the work that [`admit`](Self::admit) counted.
    fn each_piece(
        &mut self,
        mut put: impl FnMut(&[u8]) -> Result<(), XmlEncError>,
    ) -> Result<(), XmlEncError> {
        let work = self.operation.work();
        match (&self.plaintext, &mut self.workspace) {
            (Accepted::Whole(plaintext), _) => {
                work.charge(plaintext.len())?;
                if self.units == Units::Utf8 {
                    return put(plaintext.as_bytes());
                }
                // Another encoding of all of it is never in memory at once.
                let mut rest = plaintext.as_str();
                while !rest.is_empty() {
                    let (piece, after) = rest.split_at(rest.floor_char_boundary(ENCODED_AT_ONCE));
                    put(&self.decoder.encode(piece))?;
                    rest = after;
                }
                Ok(())
            }
            (Accepted::Stored(sealed, _), Some(workspace)) => {
                let mut octets = sealed.reading(workspace.within());
                // The octets are those that were accepted, or their reading
                // fails, so nothing is decoded that keeps its encoding.
                if self.units == Units::Utf8 {
                    while let Some(piece) = octets.next_piece()? {
                        work.charge(piece.len())?;
                        put(piece)?;
                    }
                    return Ok(());
                }
                let mut plaintext = PlaintextText::new(octets, work);
                let mut text = String::new();
                while plaintext.next(&mut text)? {
                    put(&self.decoder.encode(&text))?;
                    text.clear();
                }
                Ok(())
            }
            (Accepted::Stored(..), None) => unreachable!("the plaintext is in the workspace"),
        }
    }

    /// The plaintext, which may take at most `maximum` bytes of memory as the
    /// document encodes it.
    fn in_memory(&mut self, maximum: usize) -> Result<Vec<u8>, XmlEncError> {
        let length = part_length(match &self.plaintext {
            Accepted::Whole(plaintext) => self.units.width(plaintext),
            Accepted::Stored(_, length) => *length,
        });
        validate_plaintext_len(length, maximum)?;
        let mut encoded = Vec::with_capacity(length);
        self.each_piece(|piece| {
            encoded.extend_from_slice(piece);
            Ok(())
        })?;
        Ok(encoded)
    }
}

impl From<StreamingError> for XmlEncError {
    fn from(error: StreamingError) -> Self {
        match error {
            StreamingError::Policy(error) => error.into(),
            StreamingError::Provider(error)
            | StreamingError::Digest(ReferenceDigestError::Provider(error)) => error.into(),
            StreamingError::NotStreamable(error) => error.into(),
            StreamingError::Document(XmlDocumentError::Parse(error)) => error.into(),
            StreamingError::Document(error) => error.into(),
            StreamingError::Source(error) => Self::Source(error),
            StreamingError::Destination(error) => Self::Destination(error),
            StreamingError::SourceChanged => Self::SourceChanged,
            StreamingError::SourceReadOnce { maximum } => Self::SourceReadOnce { maximum },
            StreamingError::Storage(error) => Self::Storage(error),
            StreamingError::StorageChanged => Self::StorageChanged,
            StreamingError::Canonicalization(_)
            | StreamingError::Digest(_)
            | StreamingError::AnotherSignature
            | StreamingError::MissingSignature
            | StreamingError::SelectedNodeUnavailable { .. } => {
                unreachable!("decryption looks for no signature in the document")
            }
        }
    }
}
