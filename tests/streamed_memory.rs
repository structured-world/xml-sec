//! What a streaming operation keeps in memory does not grow with the document:
//! documents of many times the limit are signed, verified, encrypted and
//! decrypted, and the heap is measured.

#![cfg(all(feature = "xmldsig-sign", feature = "xml-backend-xmloxide"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use xml_sec::XmlBackend;
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::{
    PolicyViolation, ResourcePolicy, SigningPolicy, StreamingSourceReplay, VerificationPolicy,
};
use xml_sec::xmldsig::{
    DigestAlgorithm, DocumentSink, DocumentSource, DsigError, DsigStatus, HmacSigningKey,
    HmacVerificationKey, ReferenceBuilder, RereadableSource, SignContext, SignatureAlgorithm,
    SignatureBuilder, SinkError, SourceError, StreamedInput, StreamedOutput, StreamedVerification,
    Transform, UriTypeSet, VerifyContext,
};

/// Live and peak heap bytes of this test binary.
struct Tracking;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// Under `cargo test` the tests share the heap that is measured.
static MEASURED: Mutex<()> = Mutex::new(());

fn grown(by: usize) {
    let live = LIVE.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(live, Ordering::Relaxed);
}

// SAFETY: every call forwards to the system allocator with the caller's
// layout; only the byte counters are added.
unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged from the caller's contract.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            grown(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged from the caller's contract.
        unsafe { System.dealloc(pointer, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded unchanged from the caller's contract.
        let moved = unsafe { System.realloc(pointer, layout, new_size) };
        if !moved.is_null() {
            // The old block may live until the new one is filled.
            grown(new_size);
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Tracking = Tracking;

/// Runs `operation` and returns by how much the heap grew at most.
fn peak<R>(operation: impl FnOnce() -> R) -> (R, usize) {
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let result = operation();
    (result, PEAK.load(Ordering::Relaxed) - before)
}

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
/// The most a streaming operation may hold of a document in these tests.
const PREFIX: usize = 256 * KIB;
/// What the operations may hold apart from that: the window of the parser, the
/// signature as a tree, and the buffers of the output.
const WORKSPACE: usize = 768 * KIB;
/// Many times what may be held.
const LONG: usize = 64 * (PREFIX + WORKSPACE);

/// A document that is made while it is read: `unit` stands `count` times
/// between `head` and `tail`.
struct Repeated {
    head: Vec<u8>,
    unit: Vec<u8>,
    count: usize,
    tail: Vec<u8>,
    /// How many times `unit` was begun, plus one after `head`.
    part: usize,
    offset: usize,
    restarts: usize,
}

impl Repeated {
    fn new(head: &str, unit: &str, length: usize, tail: &str) -> Self {
        Self {
            head: head.into(),
            unit: unit.into(),
            count: length.div_ceil(unit.len()),
            tail: tail.into(),
            part: 0,
            offset: 0,
            restarts: 0,
        }
    }

    fn len(&self) -> usize {
        self.head.len() + self.unit.len() * self.count + self.tail.len()
    }
}

impl DocumentSource for Repeated {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SourceError> {
        let mut written = 0;
        while written < buffer.len() && self.part < self.count + 2 {
            let part = match self.part {
                0 => &self.head,
                part if part <= self.count => &self.unit,
                _ => &self.tail,
            };
            let rest = &part[self.offset..];
            let length = rest.len().min(buffer.len() - written);
            buffer[written..written + length].copy_from_slice(&rest[..length]);
            written += length;
            self.offset += length;
            if self.offset == part.len() {
                self.part += 1;
                self.offset = 0;
            }
        }
        Ok(written)
    }
}

impl RereadableSource for Repeated {
    fn restart(&mut self) -> Result<(), SourceError> {
        self.restarts += 1;
        self.part = 0;
        self.offset = 0;
        Ok(())
    }
}

/// Counts the bytes it is given and keeps the last ones.
#[derive(Default)]
struct Counted {
    length: usize,
    last: Vec<u8>,
}

impl DocumentSink for Counted {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
        self.length += bytes.len();
        self.last.extend_from_slice(bytes);
        let old = self.last.len().saturating_sub(4 * KIB);
        self.last.drain(..old);
        Ok(())
    }
}

fn limited(resources: &mut ResourcePolicy) {
    resources.max_streamed_prefix_bytes = PREFIX;
}

/// A signature of the element with the ID `x`, which is valid wherever it
/// stands: the canonical form of `SignedInfo` takes nothing from around it.
fn signature(document: &mut Repeated) -> String {
    let canonical = C14nAlgorithm::new(C14nMode::Exclusive1_0, false);
    let builder = SignatureBuilder::new(canonical.clone(), SignatureAlgorithm::HmacSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("#x")
                .transform(Transform::C14n(canonical)),
        );
    let key = HmacSigningKey::new(vec![7; 32]).expect("test key");
    let mut policy = SigningPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    limited(&mut policy.resources);
    let signing = SignContext::new(&key)
        .policy(policy)
        .xml_backend(XmlBackend::Xmloxide)
        .sign_streamed(
            StreamedInput::Once(document),
            &builder,
            StreamedOutput::Edit,
        )
        .expect("the document is signed");
    String::from_utf8(signing.edit.replacement).expect("UTF-8")
}

fn verify(
    document: &mut Repeated,
    replay: StreamingSourceReplay,
    change: impl FnOnce(&mut ResourcePolicy),
) -> Result<StreamedVerification, DsigError> {
    let key = HmacVerificationKey::new(vec![7; 32]).expect("test key");
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.xml.streaming_source_replay = replay;
    change(&mut policy.resources);
    VerifyContext::new()
        .policy(policy)
        .xml_backend(XmlBackend::Xmloxide)
        .key(&key)
        .verify_streamed(StreamedInput::Rereadable(document))
}

/// A signature before a long element, and the element.
fn signed_early(unit: &str, length: usize) -> Repeated {
    let signature = signature(&mut Repeated::new(
        "<r><d Id='x'>",
        unit,
        length,
        "</d></r>",
    ));
    let head = format!("<r>{signature}<d Id='x'>");
    Repeated::new(&head, unit, length, "</d></r>")
}

/// The long element before its signature.
fn signed_late(unit: &str, length: usize) -> Repeated {
    let signature = signature(&mut Repeated::new(
        "<r><d Id='x'>",
        unit,
        length,
        "</d></r>",
    ));
    let tail = format!("</d>{signature}</r>");
    Repeated::new("<r><d Id='x'>", unit, length, &tail)
}

/// An element with a paragraph of text.
const UNIT: &str = concat!(
    "<row id='1'>Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod ",
    "tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis ",
    "nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis ",
    "aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat ",
    "nulla pariatur. Excepteur sint occaecat cupidatat non proident &amp; sunt in culpa ",
    "qui officia deserunt mollit anim id est laborum.</row>\n"
);

fn bounded(peak: usize, limit: usize) {
    assert!(
        peak <= limit,
        "{peak} bytes were held at once, over {limit}"
    );
}

/// A signature before what it signs is verified in one pass, holding nothing
/// of the content.
#[test]
fn an_early_signature_holds_no_content() {
    let _measured = MEASURED.lock().expect("no test failed before");
    let mut document = signed_early(UNIT, LONG);
    let (verification, held) =
        peak(|| verify(&mut document, StreamingSourceReplay::Forbid, limited));
    let verification = verification.expect("one pass suffices");
    assert_eq!(verification.result.status, DsigStatus::Valid);
    assert_eq!((document.restarts, verification.reread), (0, false));
    bounded(held, WORKSPACE);
}

/// A signature after its content holds the content up to the limit, however
/// much follows.
#[test]
fn a_late_signature_holds_the_prefix_only() {
    let _measured = MEASURED.lock().expect("no test failed before");
    let near = signed_late(UNIT, PREFIX / 2);
    let mut signed = near.head.clone();
    signed.extend(near.unit.repeat(near.count));
    signed.extend(near.tail.strip_suffix(b"</r>").expect("the end tag"));
    let signed = String::from_utf8(signed).expect("UTF-8");
    let mut document = Repeated::new(&signed, UNIT, LONG, "</r>");
    let (verification, held) =
        peak(|| verify(&mut document, StreamingSourceReplay::Forbid, limited));
    let verification = verification.expect("the prefix is held");
    assert_eq!(verification.result.status, DsigStatus::Valid);
    assert_eq!((document.restarts, verification.reread), (0, false));
    bounded(held, 2 * PREFIX + WORKSPACE);
}

/// More content than the limit before the signature is refused, and with
/// permission read a second time in the same memory.
#[test]
fn a_second_pass_holds_the_prefix_only() {
    let _measured = MEASURED.lock().expect("no test failed before");
    let mut document = signed_late(UNIT, LONG);
    let (refused, held) = peak(|| verify(&mut document, StreamingSourceReplay::Forbid, limited));
    assert!(
        matches!(
            refused,
            Err(DsigError::Policy(PolicyViolation::SourceReplayForbidden {
                maximum: PREFIX
            }))
        ),
        "{refused:?}"
    );
    assert_eq!(document.restarts, 0);
    bounded(held, 2 * PREFIX + WORKSPACE);

    document.restart().expect("the document is made again");
    document.restarts = 0;
    let (verification, held) =
        peak(|| verify(&mut document, StreamingSourceReplay::AllowOnce, limited));
    let verification = verification.expect("two passes suffice");
    assert_eq!(verification.result.status, DsigStatus::Valid);
    assert_eq!((document.restarts, verification.reread), (1, true));
    bounded(held, 2 * PREFIX + WORKSPACE);
}

/// No policy can hold more than 256 MiB before a signature, so more content
/// than that is verified in two passes or not at all.
#[cfg(target_pointer_width = "64")]
#[test]
fn content_beyond_the_highest_limit_needs_two_passes() {
    let _measured = MEASURED.lock().expect("no test failed before");
    let highest = 256 * MIB;
    let raised = |resources: &mut ResourcePolicy| resources.max_streamed_prefix_bytes = highest;
    let mut document = signed_late(&"x".repeat(MIB), highest + MIB);

    let refused = verify(
        &mut document,
        StreamingSourceReplay::AllowOnce,
        |resources| {
            resources.max_streamed_prefix_bytes = highest + 1;
        },
    );
    assert!(
        matches!(
            refused,
            Err(DsigError::Policy(PolicyViolation::ResourceLimit { maximum, actual, .. }))
                if (maximum, actual) == (highest, highest + 1)
        ),
        "{refused:?}"
    );

    let refused = verify(&mut document, StreamingSourceReplay::Forbid, raised);
    assert!(
        matches!(
            refused,
            Err(DsigError::Policy(PolicyViolation::SourceReplayForbidden { maximum }))
                if maximum == highest
        ),
        "{refused:?}"
    );
    assert_eq!(document.restarts, 0);

    document.restart().expect("the document is made again");
    document.restarts = 0;
    let verification = verify(&mut document, StreamingSourceReplay::AllowOnce, raised)
        .expect("two passes suffice");
    assert_eq!(verification.result.status, DsigStatus::Valid);
    assert_eq!((document.restarts, verification.reread), (1, true));
}

/// One long comment before the signature is held as the construct it is, and
/// not a second time as a beginning that is too long to be of use.
#[test]
fn a_long_comment_is_not_held_as_a_prefix() {
    const COMMENT: usize = 12 * MIB;
    let _measured = MEASURED.lock().expect("no test failed before");
    let mut document = Repeated::new("<r><!--", "x", COMMENT, "--></r>");
    let (refused, held) = peak(|| verify(&mut document, StreamingSourceReplay::Forbid, limited));
    assert!(
        matches!(
            refused,
            Err(DsigError::MissingElement {
                element: "Signature"
            })
        ),
        "{refused:?}"
    );
    // The window with the comment doubles to 16 MiB when it grows past 8 MiB,
    // and its content is copied out of it once.
    bounded(held, 28 * MIB + 2 * PREFIX + WORKSPACE);
}

/// A draft takes the document while it is read and signed.
#[test]
fn a_draft_holds_no_document() {
    let _measured = MEASURED.lock().expect("no test failed before");
    let key = HmacSigningKey::new(vec![7; 32]).expect("test key");
    let canonical = C14nAlgorithm::new(C14nMode::Exclusive1_0, false);
    let builder = SignatureBuilder::new(canonical.clone(), SignatureAlgorithm::HmacSha256)
        .add_reference(
            ReferenceBuilder::new(DigestAlgorithm::Sha256)
                .uri("")
                .transform(Transform::Enveloped)
                .transform(Transform::C14n(canonical)),
        );
    let mut policy = SigningPolicy::default();
    limited(&mut policy.resources);
    let mut document = Repeated::new("<r><d>", UNIT, LONG, "</d></r>");
    let mut draft = Counted::default();
    let (signing, held) = peak(|| {
        SignContext::new(&key)
            .policy(policy)
            .xml_backend(XmlBackend::Xmloxide)
            .sign_streamed(
                StreamedInput::Once(&mut document),
                &builder,
                StreamedOutput::Staged(&mut draft),
            )
    });
    let signing = signing.expect("the document is signed");
    assert_eq!(
        draft.length,
        document.len() + signing.edit.replacement.len()
    );
    bounded(held, WORKSPACE);
}

/// The same operations on encrypted content.
#[cfg(feature = "xmlenc")]
mod encryption {
    use xml_sec::policy::{DecryptionPolicy, EncryptionPolicy};
    use xml_sec::xmlenc::{
        DataEncryptionAlgorithm, DecryptContext, DecryptionStorage, DocumentEncryptionOptions,
        EncryptedDataBuilder, EncryptedDataSelection, EncryptedDataType, SymmetricKeyDecryptor,
        XmlEncError,
    };

    use super::*;

    /// A draft takes the document while a part of it is encrypted or decrypted.
    #[test]
    fn a_draft_holds_no_document() {
        let _measured = MEASURED.lock().expect("no test failed before");
        let long = || Repeated::new("<r><d>", UNIT, LONG, "</d><e Id='x'>secret</e></r>");

        let mut policy = EncryptionPolicy::default();
        limited(&mut policy.resources);
        let mut document = long();
        let mut draft = Counted::default();
        let (encryption, held) = peak(|| {
            EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes256Gcm)
                .direct_key([7; 32])
                .policy(policy)
                .xml_backend(XmlBackend::Xmloxide)
                .encrypt_streamed(
                    StreamedInput::Once(&mut document),
                    DocumentEncryptionOptions {
                        element_id: Some("x"),
                    },
                    StreamedOutput::Staged(&mut draft),
                )
        });
        encryption.expect("the document is encrypted");
        bounded(held, WORKSPACE);

        let last = String::from_utf8(draft.last).expect("UTF-8");
        let start = last.rfind("</d>").expect("the end of the long element");
        let mut document = Repeated::new("<r><d>", UNIT, LONG, &last[start..]);
        let mut policy = DecryptionPolicy::default();
        limited(&mut policy.resources);
        let key = SymmetricKeyDecryptor::new([7; 32]);
        let mut draft = Counted::default();
        let (decryption, held) = peak(|| {
            DecryptContext::new(&key)
                .policy(policy)
                .xml_backend(XmlBackend::Xmloxide)
                .decrypt_streamed(
                    StreamedInput::Once(&mut document),
                    EncryptedDataSelection::Only,
                    StreamedOutput::Staged(&mut draft),
                )
        });
        decryption.expect("the document is decrypted");
        assert_eq!(draft.length, long().len());
        assert!(draft.last.ends_with(b"</d><e Id='x'>secret</e></r>"));
        bounded(held, WORKSPACE);
    }

    /// The ciphertext of long content leaves the operation while the content is
    /// read.
    #[test]
    fn long_content_is_encrypted_in_pieces() {
        let _measured = MEASURED.lock().expect("no test failed before");
        let mut document = Repeated::new("<r><d Id='x'>", UNIT, 11 * MIB, "</d></r>");
        let mut draft = Counted::default();
        let mut policy = EncryptionPolicy::default();
        limited(&mut policy.resources);
        let (encryption, held) = peak(|| {
            EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes256Gcm)
                .direct_key([7; 32])
                .policy(policy)
                .xml_backend(XmlBackend::Xmloxide)
                .encrypt_streamed(
                    StreamedInput::Once(&mut document),
                    DocumentEncryptionOptions {
                        element_id: Some("x"),
                    },
                    StreamedOutput::Staged(&mut draft),
                )
        });
        encryption.expect("the document is encrypted");
        assert!(draft.length > document.len() * 4 / 3);
        bounded(held, WORKSPACE);
    }

    /// Content longer than an operation may hold whole is refused by default and
    /// encrypted in the same memory once the policy allows its length.
    #[test]
    fn content_beyond_the_default_length_needs_a_raised_limit() {
        let _measured = MEASURED.lock().expect("no test failed before");
        let resident = ResourcePolicy::default().max_encryption_plaintext_bytes;
        let mut document = Repeated::new("<r><d Id='x'>", UNIT, 13 * MIB, "</d></r>");
        let content = document.unit.len() * document.count;
        for (maximum, accepted) in [(resident, false), (content - 1, false), (content, true)] {
            let mut policy = EncryptionPolicy::default();
            limited(&mut policy.resources);
            policy.resources.max_encryption_plaintext_bytes = maximum;
            document.restart().expect("the document is made again");
            let mut draft = Counted::default();
            let (encryption, held) = peak(|| {
                EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes256Gcm)
                    .encryption_type(EncryptedDataType::Content)
                    .direct_key([7; 32])
                    .policy(policy)
                    .xml_backend(XmlBackend::Xmloxide)
                    .encrypt_streamed(
                        StreamedInput::Once(&mut document),
                        DocumentEncryptionOptions {
                            element_id: Some("x"),
                        },
                        StreamedOutput::Staged(&mut draft),
                    )
            });
            bounded(held, WORKSPACE);
            if accepted {
                encryption.expect("the policy allows the length");
                assert!(draft.length > content * 4 / 3);
            } else {
                assert!(
                    matches!(
                        &encryption,
                        Err(XmlEncError::Policy(PolicyViolation::ResourceLimitExceeded {
                            maximum: limit, ..
                        })) if *limit == maximum
                    ),
                    "{encryption:?}"
                );
            }
        }
    }

    /// Content longer than an operation may hold whole is decrypted in the same
    /// memory when its ciphertext and plaintext are in files.
    #[test]
    fn stored_content_is_not_held() {
        let _measured = MEASURED.lock().expect("no test failed before");
        let mut document = Repeated::new("<r><d Id='x'>", UNIT, 13 * MIB, "</d></r>");
        let content = document.unit.len() * document.count;
        let mut policy = EncryptionPolicy::default();
        policy.resources.max_encryption_plaintext_bytes = content;
        let mut encrypted = Vec::new();
        EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes256Gcm)
            .encryption_type(EncryptedDataType::Content)
            .direct_key([7; 32])
            .policy(policy)
            .xml_backend(XmlBackend::Xmloxide)
            .encrypt_streamed(
                StreamedInput::Once(&mut document),
                DocumentEncryptionOptions {
                    element_id: Some("x"),
                },
                StreamedOutput::Staged(&mut encrypted),
            )
            .expect("the document is encrypted");

        let [mut ciphertext, mut plaintext, mut rest] =
            [(); 3].map(|()| tempfile::tempfile().expect("a temporary file"));
        let key = SymmetricKeyDecryptor::new([7; 32]);
        let mut policy = DecryptionPolicy::default();
        limited(&mut policy.resources);
        policy.resources.max_encryption_plaintext_bytes = content;
        let mut draft = Counted::default();
        let (decryption, held) = peak(|| {
            DecryptContext::new(&key)
                .policy(policy)
                .xml_backend(XmlBackend::Xmloxide)
                .decrypt_streamed_with_storage(
                    StreamedInput::Once(&mut encrypted.as_slice()),
                    EncryptedDataSelection::Only,
                    StreamedOutput::Observed(&mut draft),
                    DecryptionStorage {
                        ciphertext: &mut ciphertext,
                        plaintext: &mut plaintext,
                        rest: &mut rest,
                    },
                )
        });
        decryption.expect("the policy allows the length");
        assert_eq!(draft.length, document.len());
        assert!(draft.last.ends_with(b"id est laborum.</row>\n</d></r>"));
        bounded(held, WORKSPACE);
    }
}

/// A document of a gibibyte is signed and verified; the limit on the total
/// work refuses it.
#[cfg(target_pointer_width = "64")]
#[test]
fn a_gibibyte_is_verified() {
    let _measured = MEASURED.lock().expect("no test failed before");
    let text = "x".repeat(MIB);
    let mut document = signed_early(&text, 1024 * MIB);
    let (verification, held) =
        peak(|| verify(&mut document, StreamingSourceReplay::Forbid, limited));
    let verification = verification.expect("one pass suffices");
    assert_eq!(verification.result.status, DsigStatus::Valid);
    bounded(held, WORKSPACE);

    document.restart().expect("the document is made again");
    let refused = verify(&mut document, StreamingSourceReplay::Forbid, |resources| {
        resources.max_streaming_work_bytes = 64 * MIB;
    });
    assert!(
        matches!(
            refused,
            Err(DsigError::Policy(PolicyViolation::ResourceLimit { maximum, .. }))
                if maximum == 64 * MIB
        ),
        "{refused:?}"
    );
}

/// The limit on the nodes of a tree is none on the elements of a document
/// that is read.
#[test]
fn more_elements_than_a_tree_may_have_are_verified() {
    let _measured = MEASURED.lock().expect("no test failed before");
    let nodes = ResourcePolicy::default().max_xml_nodes;
    let mut document = signed_early("<b/>", (nodes + 1) * "<b/>".len());
    let verification = verify(&mut document, StreamingSourceReplay::Forbid, limited)
        .expect("the elements are read");
    assert_eq!(verification.result.status, DsigStatus::Valid);
}
