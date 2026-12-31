//! A decryption that keeps its ciphertext and plaintext in storage releases
//! nothing that was not accepted, whatever happens to the storage.

#![cfg(all(feature = "xmlenc", feature = "xml-backend-xmloxide"))]

use std::cell::Cell;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use xml_sec::XmlBackend;
use xml_sec::policy::{DecryptionPolicy, PolicyViolation};
use xml_sec::provider::CryptoProvider;
use xml_sec::xmldsig::{DocumentSink, SinkError, StreamedInput, StreamedOutput};
use xml_sec::xmlenc::{
    DataEncryptionAlgorithm, DecryptContext, DecryptionKeyResolver, DecryptionStorage,
    DecryptionStore, EncryptedDataBuilder, EncryptedDataSelection as Select, EncryptedDataType,
    EncryptedKey, KeyCandidateBudget, StreamedDecryption, SymmetricKeyDecryptor, XmlEncError,
};

const KEY: [u8; 32] = [0x17; 32];
/// More than the storage encrypts at once.
const LONG: usize = 100_000;

/// What happens to a store when it is read for the given time, from one on.
#[derive(Clone, Copy, PartialEq)]
enum Accident {
    None,
    Changed(usize),
    Broken(usize),
}

/// A file in memory that has an accident.
struct Disk {
    bytes: Cursor<Vec<u8>>,
    readings: usize,
    written: usize,
    accident: Accident,
}

impl Disk {
    fn new(accident: Accident) -> Self {
        Self {
            bytes: Cursor::default(),
            readings: 0,
            written: 0,
            accident,
        }
    }
}

impl Read for Disk {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.accident == Accident::Broken(self.readings) {
            return Err(std::io::Error::other("the disk is gone"));
        }
        self.bytes.read(buffer)
    }
}

impl Write for Disk {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.written += bytes.len();
        self.bytes.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for Disk {
    fn seek(&mut self, place: SeekFrom) -> std::io::Result<u64> {
        self.readings += 1;
        if self.accident == Accident::Changed(self.readings)
            && let Some(last) = self.bytes.get_mut().last_mut()
        {
            *last ^= 1;
        }
        self.bytes.seek(place)
    }
}

impl DecryptionStore for Disk {
    fn clear(&mut self) -> Result<(), SinkError> {
        self.bytes = Cursor::default();
        Ok(())
    }
}

struct Disks {
    ciphertext: Disk,
    plaintext: Disk,
    rest: Disk,
}

impl Disks {
    fn new() -> Self {
        Self {
            ciphertext: Disk::new(Accident::None),
            plaintext: Disk::new(Accident::None),
            rest: Disk::new(Accident::None),
        }
    }

    fn lend(&mut self) -> DecryptionStorage<'_> {
        DecryptionStorage {
            ciphertext: &mut self.ciphertext,
            plaintext: &mut self.plaintext,
            rest: &mut self.rest,
        }
    }
}

fn content() -> String {
    format!("<p>{}</p>", "é𝄞x".repeat(LONG / 7))
}

fn encrypted(plaintext: &str) -> String {
    EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes256Gcm)
        .direct_key(KEY)
        .encryption_type(EncryptedDataType::Content)
        .encrypt_xml(plaintext)
        .expect("the fixture encrypts")
        .encrypted_data_xml
}

fn document(plaintext: &str) -> String {
    format!("<a><b/>{}<c>after</c></a>", encrypted(plaintext))
}

fn staged(
    resolver: &dyn DecryptionKeyResolver,
    policy: DecryptionPolicy,
    xml: &str,
    disks: &mut Disks,
) -> (Vec<u8>, Result<StreamedDecryption, XmlEncError>) {
    let mut draft = Vec::new();
    let outcome = DecryptContext::new(resolver)
        .policy(policy)
        .xml_backend(XmlBackend::Xmloxide)
        .decrypt_streamed_with_storage(
            StreamedInput::Once(&mut xml.as_bytes()),
            Select::Only,
            StreamedOutput::Staged(&mut draft),
            disks.lend(),
        );
    (draft, outcome)
}

/// Neither the ciphertext nor the plaintext can be read in the storage.
#[test]
fn the_storage_learns_nothing_but_lengths() {
    let content = content();
    let mut disks = Disks::new();
    let (draft, outcome) = staged(
        &SymmetricKeyDecryptor::new(KEY),
        DecryptionPolicy::default(),
        &document(&content),
        &mut disks,
    );
    outcome.expect("the document decrypts");
    assert_eq!(
        String::from_utf8(draft).expect("UTF-8"),
        format!("<a><b/>{content}<c>after</c></a>")
    );
    let tags = |length: usize| length.div_ceil(32 * 1024) * 16;
    let kept = |disk: &Disk| disk.bytes.get_ref().len();
    let ciphertext = content.len() + 12 + 16;
    assert_eq!(kept(&disks.ciphertext), ciphertext + tags(ciphertext));
    assert_eq!(kept(&disks.plaintext), content.len() + tags(content.len()));
    assert_eq!(kept(&disks.rest), "<c>after</c></a>".len() + 16);
    for disk in [&disks.plaintext, &disks.rest] {
        let kept = disk.bytes.get_ref();
        for text in ["é𝄞xé𝄞xé𝄞x", "after"] {
            assert!(!kept.windows(text.len()).any(|kept| kept == text.as_bytes()));
        }
    }
}

/// What the storage returns is checked each time. Before the release starts a
/// failure releases nothing; later the draft ends where the storage failed.
#[test]
fn an_accident_of_the_storage_releases_nothing_wrong() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let content = content();
    let xml = document(&content);
    let decrypted = format!("<a><b/>{content}<c>after</c></a>");
    let ciphertext: fn(&mut Disks) -> &mut Disk = |disks| &mut disks.ciphertext;
    let plaintext: fn(&mut Disks) -> &mut Disk = |disks| &mut disks.plaintext;
    let rest: fn(&mut Disks) -> &mut Disk = |disks| &mut disks.rest;
    // The ciphertext is authenticated and then decrypted; the plaintext is
    // checked as XML and then written.
    for (disk, reading, released) in [
        (ciphertext, 1, false),
        (ciphertext, 2, false),
        (plaintext, 1, false),
        (plaintext, 2, true),
        (rest, 1, true),
    ] {
        for accident in [Accident::Changed(reading), Accident::Broken(reading)] {
            let mut disks = Disks::new();
            disk(&mut disks).accident = accident;
            let (draft, outcome) = staged(&key, DecryptionPolicy::default(), &xml, &mut disks);
            assert_eq!(disk(&mut disks).readings, reading);
            let error = outcome.expect_err("the storage has an accident");
            assert!(
                match accident {
                    Accident::Changed(_) => matches!(error, XmlEncError::StorageChanged),
                    _ => matches!(error, XmlEncError::Storage(_)),
                },
                "{error:?}"
            );
            if released {
                assert!(decrypted.as_bytes().starts_with(&draft));
                assert!(draft.len() < decrypted.len());
            } else {
                assert_eq!(draft, b"<a><b/>");
            }
        }
    }
}

/// A ciphertext with a wrong tag makes no plaintext, not even in storage.
#[test]
fn a_wrong_tag_stores_no_plaintext() {
    let xml = document(&content());
    let mut disks = Disks::new();
    let wrong = SymmetricKeyDecryptor::new([1; 32]);
    let (draft, outcome) = staged(&wrong, DecryptionPolicy::default(), &xml, &mut disks);
    let error = outcome.expect_err("the key is another one");
    assert!(
        matches!(error, XmlEncError::AeadAuthenticationFailed),
        "{error:?}"
    );
    assert_eq!(draft, b"<a><b/>");
    assert_eq!(disks.plaintext.written, 0);
}

/// Resolves several content keys.
struct Several(Vec<Vec<u8>>, Cell<usize>);

impl DecryptionKeyResolver for Several {
    fn consults_encrypted_keys(&self) -> bool {
        false
    }

    fn resolve_key(
        &self,
        _provider: &dyn CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _encrypted_key: Option<&EncryptedKey>,
    ) -> Result<Vec<u8>, XmlEncError> {
        Err(XmlEncError::KeyNotFound)
    }

    fn resolve_key_candidates(
        &self,
        _provider: &dyn CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _encrypted_key: Option<&EncryptedKey>,
        budget: &mut KeyCandidateBudget,
    ) -> Result<Vec<Vec<u8>>, XmlEncError> {
        self.1.set(self.1.get() + 1);
        budget.consume(self.0.len())?;
        Ok(self.0.clone())
    }
}

/// Every key is tried on the one ciphertext that was stored, and a storage
/// that fails is no reason to try the next one.
#[test]
fn keys_are_tried_over_the_same_ciphertext() {
    let xml = document("<x/>");
    let keys = |keys: &[u8]| Several(keys.iter().map(|&key| vec![key; 32]).collect(), 0.into());
    let mut disks = Disks::new();
    let (draft, outcome) = staged(
        &keys(&[1, 2, KEY[0], 3]),
        DecryptionPolicy::default(),
        &xml,
        &mut disks,
    );
    outcome.expect("the third key fits");
    assert_eq!(draft, b"<a><b/><x/><c>after</c></a>");
    assert_eq!(disks.ciphertext.readings, 4);

    let mut disks = Disks::new();
    disks.ciphertext.accident = Accident::Broken(2);
    let (draft, outcome) = staged(
        &keys(&[1, 2, KEY[0]]),
        DecryptionPolicy::default(),
        &xml,
        &mut disks,
    );
    assert!(matches!(outcome, Err(XmlEncError::Storage(_))));
    assert_eq!(disks.ciphertext.readings, 2);
    assert_eq!(draft, b"<a><b/>");

    // The plaintext of the first key cannot be read back to be checked.
    for accident in [Accident::Broken(1), Accident::Changed(1)] {
        let mut disks = Disks::new();
        disks.plaintext.accident = accident;
        let (draft, outcome) = staged(
            &keys(&[KEY[0], 1]),
            DecryptionPolicy::default(),
            &xml,
            &mut disks,
        );
        assert!(matches!(
            outcome,
            Err(XmlEncError::Storage(_) | XmlEncError::StorageChanged)
        ));
        assert_eq!(disks.ciphertext.readings, 2, "no other key is tried");
        assert_eq!(draft, b"<a><b/>");
    }
}

/// Together the stores hold what the policy permits, and exactly that fits.
#[test]
fn the_stores_are_limited() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let xml = document("<x/>");
    let needed = (4 + 12 + 16 + 16) + (4 + 16) + (16 + 16);
    for (maximum, fits) in [(needed, true), (needed - 1, false), (0, false)] {
        let mut policy = DecryptionPolicy::default();
        policy.resources.max_decryption_storage_bytes = maximum;
        let (draft, outcome) = staged(&key, policy, &xml, &mut Disks::new());
        if fits {
            outcome.expect("the stores have room");
            continue;
        }
        let error = outcome.expect_err("one byte is missing");
        assert!(
            matches!(
                error,
                XmlEncError::Policy(PolicyViolation::ResourceLimitExceeded {
                    resource: "decryption storage bytes",
                    maximum: limit,
                }) if limit == maximum
            ),
            "{error:?}"
        );
        assert_eq!(draft, b"<a><b/>");
    }
}

/// What a store held before counts for nothing: it is dropped before anything
/// is written, also from the stores that the operation then does not need.
#[test]
fn the_stores_lose_what_they_held() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let xml = document("<x/>");
    let decrypted = |maximum| {
        let mut disks = Disks::new();
        for disk in [&mut disks.ciphertext, &mut disks.plaintext, &mut disks.rest] {
            disk.bytes = Cursor::new(vec![b'x'; LONG]);
        }
        let mut policy = DecryptionPolicy::default();
        policy.resources.max_decryption_storage_bytes = maximum;
        let outcome = DecryptContext::new(&key)
            .policy(policy)
            .xml_backend(XmlBackend::Xmloxide)
            .decrypt_streamed_with_storage(
                StreamedInput::Once(&mut xml.as_bytes()),
                Select::Only,
                StreamedOutput::Edit,
                disks.lend(),
            );
        let kept = [&disks.ciphertext, &disks.plaintext, &disks.rest]
            .map(|disk| disk.bytes.get_ref().len());
        (outcome, kept)
    };
    let (ciphertext, plaintext) = (4 + 12 + 16 + 16, 4 + 16);
    let (outcome, kept) = decrypted(ciphertext + plaintext);
    let edit = outcome.expect("the stores have room").edit;
    assert_eq!(edit.expect("nothing is written").replacement, b"<x/>");
    assert_eq!(kept, [ciphertext, plaintext, 0]);
    // The plaintext is never written.
    let (outcome, kept) = decrypted(ciphertext - 1);
    outcome.expect_err("the ciphertext does not fit");
    assert_eq!(kept, [0; 3]);
}

/// A small tail and an element longer than what may be held of the document
/// need storage, which lets neither count toward that limit.
#[test]
fn stored_content_needs_no_room_in_the_prefix() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let content = content();
    let xml = document(&content);
    let mut policy = DecryptionPolicy::default();
    policy.resources.max_streamed_prefix_bytes = LONG / 2;
    let error = DecryptContext::new(&key)
        .policy(policy.clone())
        .xml_backend(XmlBackend::Xmloxide)
        .decrypt_streamed(
            StreamedInput::Once(&mut xml.as_bytes()),
            Select::Only,
            StreamedOutput::Edit,
        )
        .expect_err("the ciphertext does not fit in memory");
    assert!(
        matches!(
            error,
            XmlEncError::Policy(PolicyViolation::ResourceLimitExceeded {
                resource: "retained streamed document prefix bytes",
                ..
            })
        ),
        "{error:?}"
    );
    let (draft, outcome) = staged(&key, policy, &xml, &mut Disks::new());
    outcome.expect("the ciphertext is stored");
    assert!(draft.len() > content.len());
}

/// The limits of the policy on the plaintext and on the work hold for stored
/// content too.
#[test]
fn the_policy_limits_stored_content() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let content = content();
    let xml = document(&content);
    let refusal = |policy: DecryptionPolicy| {
        let (draft, outcome) = staged(&key, policy, &xml, &mut Disks::new());
        assert_eq!(draft, b"<a><b/>");
        outcome.expect_err("the policy forbids it").to_string()
    };
    let mut policy = DecryptionPolicy::default();
    policy.resources.max_encryption_plaintext_bytes = content.len();
    staged(&key, policy.clone(), &xml, &mut Disks::new())
        .1
        .expect("the limit itself fits");
    policy.resources.max_encryption_plaintext_bytes = content.len() - 1;
    let error = refusal(policy);
    assert!(error.contains("encryption plaintext bytes"), "{error}");

    // All reading and writing takes from one allowance, so with less and less
    // of it the operation ends at each of its steps, always for this reason.
    let mut fits = false;
    for quarter in 4..=80 {
        let mut policy = DecryptionPolicy::default();
        policy.resources.max_streaming_work_bytes = xml.len() * quarter / 4;
        let (draft, outcome) = staged(&key, policy, &xml, &mut Disks::new());
        match outcome {
            Ok(_) => fits = true,
            Err(error) => {
                assert!(!fits, "more work is refused where less was not");
                assert!(
                    error
                        .to_string()
                        .contains("cumulative streaming work bytes"),
                    "{error:?}"
                );
                let whole = format!("<a><b/>{content}<c>after</c></a>");
                assert!(whole.as_bytes().starts_with(&draft));
            }
        }
    }
    assert!(fits, "the work ends");
}

/// Too little work for the release is noticed before the release starts, also
/// when what is short is only the reading of the rest of the document.
#[test]
fn a_release_that_starts_has_the_work_it_needs() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let content = content();
    // With its tag, for the base64 of a ciphertext can contain the word alone.
    let xml = document(&content).replace("<c>after", &format!("<c>{}", "after".repeat(LONG / 5)));
    let utf16 = std::iter::once(0xfeff)
        .chain(xml.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    for source in [xml.into_bytes(), utf16] {
        let run = |work, observed: bool| {
            let mut policy = DecryptionPolicy::default();
            policy.resources.max_streaming_work_bytes = work;
            let mut written = Vec::new();
            let output = if observed {
                StreamedOutput::Observed(&mut written)
            } else {
                StreamedOutput::Staged(&mut written)
            };
            let outcome = DecryptContext::new(&key)
                .policy(policy)
                .xml_backend(XmlBackend::Xmloxide)
                .decrypt_streamed_with_storage(
                    StreamedInput::Once(&mut source.as_slice()),
                    Select::Only,
                    output,
                    Disks::new().lend(),
                );
            (written, outcome.map(drop))
        };
        let (mut refused, mut fits) = (0, source.len() * 40);
        run(fits, true).1.expect("this is enough work");
        while fits - refused > 1 {
            let middle = usize::midpoint(refused, fits);
            if run(middle, true).1.is_ok() {
                fits = middle;
            } else {
                refused = middle;
            }
        }
        run(fits, false).1.expect("a draft needs the same work");
        // The release takes less than half of the work.
        for work in (fits / 2..fits).rev().step_by(fits / 100) {
            for observed in [true, false] {
                let (written, outcome) = run(work, observed);
                let error = outcome.expect_err("there is too little work").to_string();
                assert!(error.contains("cumulative streaming work bytes"), "{error}");
                let start = "<a><b/>";
                let longest = if observed { 0 } else { 2 * start.len() + 2 };
                assert!(
                    written.len() <= longest,
                    "{} bytes were written with work for {work} of {fits}",
                    written.len()
                );
            }
        }
    }
}

/// The application makes a change itself, so it is in memory and has to fit
/// there. What follows the element is not kept for it.
#[test]
fn an_edit_is_returned_from_storage() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let content = content();
    let xml = document(&content);
    let mut disks = Disks::new();
    let decryption = DecryptContext::new(&key)
        .xml_backend(XmlBackend::Xmloxide)
        .decrypt_streamed_with_storage(
            StreamedInput::Once(&mut xml.as_bytes()),
            Select::Only,
            StreamedOutput::Edit,
            disks.lend(),
        )
        .expect("the document decrypts");
    let edit = decryption.edit.expect("the change to make");
    assert_eq!(edit.replacement, content.as_bytes());
    assert_eq!(disks.rest.written, 0);
}

/// The limit on a plaintext in memory bounds what the application gets, which
/// is longer than the UTF-8 plaintext in a document in UTF-16.
#[test]
fn an_edit_is_limited_as_the_document_encodes_it() {
    let key = SymmetricKeyDecryptor::new(KEY);
    let plaintext = "<x>four</x>";
    let xml = document(plaintext);
    let utf16: Vec<u8> = std::iter::once(0xfeff)
        .chain(xml.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    for (source, length) in [
        (xml.as_bytes(), plaintext.len()),
        (&utf16, 2 * plaintext.len()),
    ] {
        for stored in [false, true] {
            let decrypted = |maximum| {
                let mut policy = DecryptionPolicy::default();
                policy.resources.max_encryption_plaintext_bytes = maximum;
                let context = DecryptContext::new(&key)
                    .policy(policy)
                    .xml_backend(XmlBackend::Xmloxide);
                let mut source = source;
                let input = StreamedInput::Once(&mut source);
                if stored {
                    context.decrypt_streamed_with_storage(
                        input,
                        Select::Only,
                        StreamedOutput::Edit,
                        Disks::new().lend(),
                    )
                } else {
                    context.decrypt_streamed(input, Select::Only, StreamedOutput::Edit)
                }
            };
            let result = decrypted(length).expect("it fits");
            let change = result.edit.expect("nothing is written");
            assert_eq!(change.replacement.len(), length);
            let error = decrypted(length - 1).expect_err("one byte is missing");
            assert!(
                matches!(
                    error,
                    XmlEncError::Policy(PolicyViolation::ResourceLimit { maximum, actual, .. })
                        if (maximum, actual) == (length - 1, length)
                ),
                "{error:?}"
            );
        }
    }
}

/// A plaintext that the document encodes in another way is encoded in pieces,
/// so no second copy of all of it is made for a sink.
#[test]
fn a_plaintext_is_encoded_in_pieces() {
    #[derive(Default)]
    struct Pieces {
        bytes: Vec<u8>,
        longest: usize,
    }
    impl DocumentSink for Pieces {
        fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), SinkError> {
            self.longest = self.longest.max(bytes.len());
            self.bytes.extend_from_slice(bytes);
            Ok(())
        }
    }
    let key = SymmetricKeyDecryptor::new(KEY);
    let plaintext = content();
    let utf16 = |xml: &str, unit: fn(u16) -> [u8; 2]| -> Vec<u8> {
        std::iter::once(0xfeff)
            .chain(xml.encode_utf16())
            .flat_map(unit)
            .collect()
    };
    for unit in [u16::to_le_bytes, u16::to_be_bytes] {
        let source = utf16(&document(&plaintext), unit);
        let decrypted = utf16(&format!("<a><b/>{plaintext}<c>after</c></a>"), unit);
        for stored in [false, true] {
            let context = DecryptContext::new(&key).xml_backend(XmlBackend::Xmloxide);
            let mut source = source.as_slice();
            let input = StreamedInput::Once(&mut source);
            let mut sink = Pieces::default();
            let output = StreamedOutput::Observed(&mut sink);
            if stored {
                let mut disks = Disks::new();
                context.decrypt_streamed_with_storage(input, Select::Only, output, disks.lend())
            } else {
                context.decrypt_streamed(input, Select::Only, output)
            }
            .expect("the document decrypts");
            assert!(sink.bytes == decrypted, "stored: {stored}");
            assert!(sink.longest <= 64 * 1024, "{} at once", sink.longest);
        }
    }
}

/// A sink that fails is told from a store that fails.
#[test]
fn a_failing_sink_is_no_failing_store() {
    struct Full;
    impl DocumentSink for Full {
        fn write_bytes(&mut self, _bytes: &[u8]) -> Result<(), SinkError> {
            Err("the disk is full".into())
        }
    }
    let error = DecryptContext::new(&SymmetricKeyDecryptor::new(KEY))
        .xml_backend(XmlBackend::Xmloxide)
        .decrypt_streamed_with_storage(
            StreamedInput::Once(&mut document("<x/>").as_bytes()),
            Select::Only,
            StreamedOutput::Observed(&mut Full),
            Disks::new().lend(),
        )
        .expect_err("the sink fails");
    assert!(matches!(error, XmlEncError::Destination(_)), "{error:?}");
}

/// Real files work as stores, also when they had other content before.
#[test]
fn files_are_stores() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut files = ["ciphertext", "plaintext", "rest"].map(|name| {
        let mut file = std::fs::File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.path().join(name))
            .expect("a new file");
        file.write_all(&[b'x'; 300]).expect("the disk has room");
        file
    });
    let [ciphertext, plaintext, rest] = &mut files;
    let content = content();
    let mut decrypted = Vec::new();
    DecryptContext::new(&SymmetricKeyDecryptor::new(KEY))
        .xml_backend(XmlBackend::Xmloxide)
        .decrypt_streamed_with_storage(
            StreamedInput::Once(&mut document(&content).as_bytes()),
            Select::Only,
            StreamedOutput::Observed(&mut decrypted),
            DecryptionStorage {
                ciphertext,
                plaintext,
                rest,
            },
        )
        .expect("the document decrypts");
    assert_eq!(
        String::from_utf8(decrypted).expect("UTF-8"),
        format!("<a><b/>{content}<c>after</c></a>")
    );
}

/// A provider that decrypts at once only is named, before a key is asked for.
#[cfg(feature = "aws-lc-fips")]
#[test]
fn a_provider_without_the_capability_is_refused() {
    use xml_sec::provider::AwsLcFipsProvider;
    use xml_sec::xmldsig::NotStreamable;
    let keys = Several(vec![KEY.to_vec()], 0.into());
    let error = DecryptContext::new(&keys)
        .provider(&AwsLcFipsProvider)
        .xml_backend(XmlBackend::Xmloxide)
        .decrypt_streamed_with_storage(
            StreamedInput::Once(&mut document("<x/>").as_bytes()),
            Select::Only,
            StreamedOutput::Edit,
            Disks::new().lend(),
        )
        .expect_err("the provider decrypts at once only");
    assert!(
        matches!(
            &error,
            XmlEncError::NotStreamable(NotStreamable::Decryption { provider, algorithm })
                if *provider == AwsLcFipsProvider.name()
                    && *algorithm == DataEncryptionAlgorithm::Aes256Gcm.uri()
        ),
        "{error:?}"
    );
    assert_eq!(keys.1.get(), 0);
}
