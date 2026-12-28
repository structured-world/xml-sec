use std::io::{Cursor, Read, Seek, Write};

use super::*;
use crate::policy::PolicyViolation;
use crate::provider::default_provider;
use crate::xmldsig::streamed::SinkError;

const TAG: usize = 16;
const PLENTY: usize = 1 << 24;

/// A store that hands out at most `piece` bytes at once, and may fail.
struct Shelf {
    bytes: Cursor<Vec<u8>>,
    piece: usize,
    broken: bool,
    /// Whether clearing fails, whatever `broken` says of the rest.
    stuck: bool,
}

impl Shelf {
    fn new(piece: usize) -> Self {
        Self {
            bytes: Cursor::default(),
            piece,
            broken: false,
            stuck: false,
        }
    }

    fn check(&self) -> std::io::Result<()> {
        works(!self.broken)
    }
}

fn works(does: bool) -> std::io::Result<()> {
    does.then_some(())
        .ok_or_else(|| std::io::Error::other("the disk is gone"))
}

impl Read for Shelf {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.check()?;
        let length = buffer.len().min(self.piece);
        self.bytes.read(&mut buffer[..length])
    }
}

impl Write for Shelf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.check()?;
        self.bytes.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for Shelf {
    fn seek(&mut self, place: std::io::SeekFrom) -> std::io::Result<u64> {
        self.bytes.seek(place)
    }
}

impl DecryptionStore for Shelf {
    fn clear(&mut self) -> Result<(), SinkError> {
        works(!self.stuck)?;
        self.bytes = Cursor::default();
        Ok(())
    }
}

/// A store alone in its quota.
fn store(shelf: &mut Shelf, maximum: usize) -> Store<'_> {
    Store {
        storage: shelf,
        quota: Rc::new(Quota {
            maximum,
            held: Cell::new([0; 3]),
        }),
        share: 0,
    }
}

fn written(
    shelf: &mut Shelf,
    content: &[u8],
    piece: usize,
    work: &StreamingWork,
) -> Result<Sealed, StreamingError> {
    let mut writer = RecordWriter::begin(store(shelf, usize::MAX), default_provider(), work)?;
    for piece in content.chunks(piece) {
        writer.push(piece)?;
    }
    Ok(writer.finish()?.into_sealed())
}

fn read(reading: &mut PartReading<'_>) -> Result<Vec<u8>, StreamingError> {
    let mut all = Vec::new();
    while let Some(piece) = reading.next_piece()? {
        all.extend_from_slice(piece);
    }
    Ok(all)
}

fn content(length: usize) -> Vec<u8> {
    (0..=250).cycle().take(length).collect()
}

/// A part comes back as it was written, on both sides of a block, however
/// little the store returns at once, and as often as it is read.
#[test]
fn a_part_comes_back_as_it_was_written() {
    let block = BLOCK_LENGTH;
    for length in [0, 1, block - 1, block, block + 1, 2 * block, 2 * block + 5] {
        for piece in [97, usize::MAX] {
            let work = StreamingWork::new(PLENTY);
            let content = content(length);
            let mut shelf = Shelf::new(piece);
            let sealed = written(&mut shelf, &content, piece, &work).expect("the part fits");
            assert_eq!(sealed.len(), length as u64);
            let kept = shelf.bytes.get_ref();
            assert_eq!(kept.len(), length + length.div_ceil(block) * TAG);
            if length > 16 {
                assert!(
                    !kept.windows(16).any(|kept| *kept == content[..16]),
                    "the store sees the content"
                );
            }
            let mut reading = sealed.reading(store(&mut shelf, 0));
            let before = work.account().work_used();
            assert_eq!(read(&mut reading).expect("nothing changed"), content);
            let taken = work.account().work_used() - before;
            assert_eq!(taken as u64, sealed.reading_work(), "{length}");
            reading.restart();
            reading.next_piece().expect("nothing changed");
            reading.restart();
            assert_eq!(read(&mut reading).expect("nothing changed"), content);
        }
    }
}

/// Whatever is done to the store, the part is not read from it as something
/// else.
#[test]
fn a_changed_store_is_noticed() {
    type Change = fn(&mut Vec<u8>, usize);
    let stored_block = BLOCK_LENGTH + TAG;
    let changes: [(&str, Change); 7] = [
        ("a bit", |bytes, _| bytes[5] ^= 1),
        ("a tag", |bytes, _| *bytes.last_mut().expect("a tag") ^= 1),
        ("blocks swapped", |bytes, block| {
            let (first, second) = bytes.split_at_mut(block);
            first.swap_with_slice(&mut second[..block]);
        }),
        ("a block repeated", |bytes, block| {
            bytes.copy_within(..block, block);
        }),
        ("a block missing", |bytes, block| drop(bytes.drain(..block))),
        ("the end missing", |bytes, _| {
            bytes.truncate(bytes.len() - 1);
        }),
        ("more bytes", |bytes, _| bytes.push(0)),
    ];
    for (name, change) in changes {
        let work = StreamingWork::new(PLENTY);
        let mut shelf = Shelf::new(usize::MAX);
        let sealed = written(&mut shelf, &content(2 * BLOCK_LENGTH + 5), 4096, &work)
            .expect("the part fits");
        change(shelf.bytes.get_mut(), stored_block);
        let error =
            read(&mut sealed.reading(store(&mut shelf, 0))).expect_err("the store was changed");
        assert!(
            matches!(error, StreamingError::StorageChanged),
            "{name}: {error:?}"
        );
    }
}

/// What another writing left, under another key, is no part of this one.
#[test]
fn an_earlier_part_is_not_taken_for_this_one() {
    let work = StreamingWork::new(PLENTY);
    let mut shelf = Shelf::new(usize::MAX);
    written(&mut shelf, b"one", 3, &work).expect("the part fits");
    let earlier = shelf.bytes.get_ref().clone();
    let sealed = written(&mut shelf, b"two", 3, &work).expect("the part fits");
    assert_ne!(*shelf.bytes.get_ref(), earlier);
    *shelf.bytes.get_mut() = earlier;
    let error = read(&mut sealed.reading(store(&mut shelf, 0))).expect_err("another part");
    assert!(matches!(error, StreamingError::StorageChanged), "{error:?}");
}

/// The stores share one limit, and a store that is written anew gives back
/// what it held.
#[test]
fn the_stores_share_a_limit() {
    let work = StreamingWork::new(PLENTY);
    let [mut one, mut two, mut three] = [(); 3].map(|()| Shelf::new(usize::MAX));
    let full = 3 * TAG + 30;
    let storage = DecryptionStorage {
        ciphertext: &mut one,
        plaintext: &mut two,
        rest: &mut three,
    };
    let resources = ResourcePolicy {
        max_decryption_storage_bytes: full,
        ..Default::default()
    };
    let mut stores = Stores::emptied(storage, &resources).expect("the stores work");
    let write = |store: Store<'_>, length: usize| {
        let mut writer = RecordWriter::begin(store, default_provider(), &work)?;
        writer.push(&content(length))?;
        writer.finish().map(drop)
    };
    write(stores.ciphertext.within(), 10).expect("there is room");
    write(stores.rest.within(), 10).expect("there is room");
    for _ in 0..2 {
        write(stores.plaintext.within(), 10).expect("each time there is room");
        let error = write(stores.plaintext.within(), 11).expect_err("one byte too many");
        assert!(full_at(&error, full), "{error:?}");
    }
}

/// A store that cannot be emptied ends the operation before it writes, and a
/// part is not written behind what its store still holds.
#[test]
fn a_store_that_is_not_emptied_is_not_written() {
    for stuck in 0..3 {
        let mut shelves = [(); 3].map(|()| Shelf::new(usize::MAX));
        for shelf in &mut shelves {
            shelf.bytes.get_mut().extend(b"old");
        }
        shelves[stuck].stuck = true;
        let [ciphertext, plaintext, rest] = &mut shelves;
        let storage = DecryptionStorage {
            ciphertext,
            plaintext,
            rest,
        };
        let error = Stores::emptied(storage, &ResourcePolicy::default())
            .err()
            .expect("a store fails");
        assert!(matches!(error, StreamingError::Storage(_)), "{error:?}");
        assert_eq!(shelves[stuck].bytes.get_ref(), b"old");
    }

    let work = StreamingWork::new(PLENTY);
    let mut shelf = Shelf::new(usize::MAX);
    shelf.bytes.get_mut().extend(b"old");
    shelf.stuck = true;
    let error = RecordWriter::begin(store(&mut shelf, usize::MAX), default_provider(), &work)
        .err()
        .expect("the store fails");
    assert!(matches!(error, StreamingError::Storage(_)), "{error:?}");
    assert_eq!(shelf.bytes.get_ref(), b"old");
}

/// Whether the stores hold the `limit` they may hold.
fn full_at(error: &StreamingError, limit: usize) -> bool {
    matches!(
        error,
        StreamingError::Policy(PolicyViolation::ResourceLimitExceeded { resource, maximum })
            if *resource == "decryption storage bytes" && *maximum == limit
    )
}

/// A part takes the work of the operation, which is refused as such whether
/// the part or the operation asks for more, and nothing is left then.
#[test]
fn a_part_takes_the_work_of_the_operation() {
    let refused = |error: &StreamingError, total: usize| {
        matches!(
            error,
            StreamingError::Policy(
                PolicyViolation::ResourceLimitExceeded { resource, maximum }
                    | PolicyViolation::ResourceLimit { resource, maximum, .. }
            ) if *resource == "cumulative streaming work bytes" && *maximum == total
        )
    };
    let total = 1000;
    let work = StreamingWork::new(total);
    work.charge(900).expect("there is work left");
    let mut shelf = Shelf::new(usize::MAX);
    let error = written(&mut shelf, &content(100), 100, &work)
        .err()
        .expect("the operation did too much before");
    assert!(refused(&error, total), "{error:?}");
    work.charge(1).expect_err("nothing is left");

    // Reading again and again ends as well.
    let work = StreamingWork::new(total);
    let sealed = written(&mut shelf, &content(100), 100, &work).expect("the work suffices");
    let mut reading = sealed.reading(store(&mut shelf, 0));
    let error = (0..10)
        .find_map(|_| {
            reading.restart();
            read(&mut reading).err()
        })
        .expect("the work ends");
    assert!(refused(&error, total), "{error:?}");
}

/// A provider learns that a lent part failed, not why, and cannot go on; the
/// operation learns the reason.
#[test]
fn a_lent_part_keeps_why_it_failed() {
    let work = StreamingWork::new(PLENTY);
    let mut shelf = Shelf::new(usize::MAX);
    let sealed = written(&mut shelf, &content(100), 100, &work).expect("the part fits");
    shelf.bytes.get_mut()[0] ^= 1;
    let mut lent = Lent::new(sealed.reading(store(&mut shelf, 0)));
    assert_eq!(lent.length(), 100);
    for _ in 0..2 {
        assert!(matches!(lent.next_piece(), Err(ProviderError::LentStorage)));
    }
    assert!(matches!(lent.restart(), Err(ProviderError::LentStorage)));
    assert!(matches!(
        lent.returned(),
        Err(StreamingError::StorageChanged)
    ));

    let writer = RecordWriter::begin(store(&mut shelf, 100), default_provider(), &work)
        .expect("an empty part fits");
    let mut lent = Lent::new(writer);
    lent.write(b"kept for the block")
        .expect("nothing is stored");
    for _ in 0..2 {
        let error = lent.write(&content(BLOCK_LENGTH));
        assert!(matches!(error, Err(ProviderError::LentStorage)));
    }
    let error = lent.returned().err().expect("it failed");
    assert!(full_at(&error, 100), "{error:?}");
}

/// A store that fails is no store that was changed.
#[test]
fn a_failing_store_is_reported_as_such() {
    let work = StreamingWork::new(PLENTY);
    let mut shelf = Shelf::new(usize::MAX);
    let sealed = written(&mut shelf, b"content", 7, &work).expect("the part fits");
    shelf.broken = true;
    let error = read(&mut sealed.reading(store(&mut shelf, 0))).expect_err("it fails");
    assert!(matches!(error, StreamingError::Storage(_)), "{error:?}");
    // Beginning empties the store and succeeds: what fails is the write.
    let mut writer = RecordWriter::begin(store(&mut shelf, usize::MAX), default_provider(), &work)
        .expect("the store is emptied");
    let error = writer
        .push(b"content")
        .and_then(|()| writer.finish().map(drop))
        .expect_err("it fails");
    assert!(matches!(error, StreamingError::Storage(_)), "{error:?}");
    assert!(shelf.bytes.get_ref().is_empty());
}
