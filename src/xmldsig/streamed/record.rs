//! Parts of a document in storage that others may read and change: encrypted
//! and authenticated there, with a key for each writing that stays here.

use alloc::rc::Rc;
use alloc::{vec, vec::Vec};
use core::cell::Cell;
use core::num::NonZeroU32;

use structured_asn1::aead::{Algorithm, Tag, record};
use structured_asn1::memory::Memory;
use zeroize::Zeroizing;

use super::error::StreamingError;
use super::storage::{DecryptionStorage, DecryptionStore};
use crate::document::StreamingWork;
use crate::policy::{PolicyViolation, ResourcePolicy, resource_name};
use crate::provider::{CryptoProvider, PlaintextWorkspace, ProviderError, StoredCiphertext};

/// How many bytes are encrypted at once, unless fewer are left.
const BLOCK: NonZeroU32 = NonZeroU32::new(32 * 1024).expect("a block has bytes");
const BLOCK_LENGTH: usize = BLOCK.get() as usize;

/// What the stores of one operation hold.
struct Quota {
    maximum: usize,
    held: Cell<[usize; 3]>,
}

/// One store and its share of the quota.
pub(crate) struct Store<'s> {
    storage: &'s mut dyn DecryptionStore,
    quota: Rc<Quota>,
    share: usize,
}

/// The stores of one operation.
pub(crate) struct Stores<'s> {
    pub(crate) ciphertext: Store<'s>,
    pub(crate) plaintext: Store<'s>,
    pub(crate) rest: Store<'s>,
}

impl<'s> Stores<'s> {
    /// Drops what the stores held, so the quota counts all that is in them.
    pub(crate) fn emptied(
        storage: DecryptionStorage<'s>,
        resources: &ResourcePolicy,
    ) -> Result<Self, StreamingError> {
        let DecryptionStorage {
            ciphertext,
            plaintext,
            rest,
        } = storage;
        let quota = Rc::new(Quota {
            maximum: resources.max_decryption_storage_bytes,
            held: Cell::new([0; 3]),
        });
        let store = |storage: &'s mut dyn DecryptionStore, share| {
            storage.clear().map_err(StreamingError::Storage)?;
            Ok::<_, StreamingError>(Store {
                storage,
                quota: Rc::clone(&quota),
                share,
            })
        };
        Ok(Self {
            ciphertext: store(ciphertext, 0)?,
            plaintext: store(plaintext, 1)?,
            rest: store(rest, 2)?,
        })
    }
}

impl Store<'_> {
    /// The same store for a shorter time.
    pub(crate) fn within(&mut self) -> Store<'_> {
        Store {
            storage: &mut *self.storage,
            quota: Rc::clone(&self.quota),
            share: self.share,
        }
    }

    fn clear(&mut self) -> Result<(), StreamingError> {
        self.storage.clear().map_err(StreamingError::Storage)?;
        let mut held = self.quota.held.get();
        held[self.share] = 0;
        self.quota.held.set(held);
        Ok(())
    }

    fn take(&mut self, block: &[u8], tag: &Tag) -> Result<(), StreamingError> {
        let maximum = self.quota.maximum;
        let mut held = self.quota.held.get();
        let more = block.len() + tag.len();
        // Together the shares never pass the maximum.
        if more > maximum - held.iter().sum::<usize>() {
            return Err(PolicyViolation::ResourceLimitExceeded {
                resource: resource_name::DECRYPTION_STORAGE_BYTES,
                maximum,
            }
            .into());
        }
        held[self.share] += more;
        self.quota.held.set(held);
        self.storage
            .write_bytes(block)
            .and_then(|()| self.storage.write_bytes(tag))
            .map_err(StreamingError::Storage)
    }
}

/// Writes one part.
pub(crate) struct RecordWriter<'s> {
    store: Store<'s>,
    work: StreamingWork,
    writer: record::Writer<Memory>,
    /// The bytes that do not fill a block yet.
    block: Zeroizing<Vec<u8>>,
}

impl<'s> RecordWriter<'s> {
    /// Starts to write to `store`, which loses what it held.
    pub(crate) fn begin(
        mut store: Store<'s>,
        provider: &dyn CryptoProvider,
        work: &StreamingWork,
    ) -> Result<Self, StreamingError> {
        store.clear()?;
        let mut key = Zeroizing::new([0; 32]);
        provider.fill_random(&mut key[..])?;
        let mut identity = [0; 16];
        provider.fill_random(&mut identity)?;
        let writer = record::Writer::begin(
            work.account().clone(),
            Algorithm::Aes256Gcm,
            key,
            identity,
            BLOCK,
        )
        .expect("a record is written with this algorithm");
        Ok(Self {
            store,
            work: work.clone(),
            writer,
            block: Zeroizing::new(Vec::with_capacity(BLOCK_LENGTH)),
        })
    }

    pub(crate) fn push(&mut self, mut bytes: &[u8]) -> Result<(), StreamingError> {
        while !bytes.is_empty() {
            let room = BLOCK_LENGTH - self.block.len();
            let (taken, rest) = bytes.split_at(bytes.len().min(room));
            self.block.extend_from_slice(taken);
            bytes = rest;
            if self.block.len() == BLOCK_LENGTH {
                let store = &mut self.store;
                self.writer
                    .append(&mut self.block, |_, block, tag| store.take(block, tag))
                    .map_err(|error| stopped(&self.work, error))?;
                self.block.clear();
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<StoredPart<'s>, StreamingError> {
        let Self {
            mut store,
            work,
            writer,
            mut block,
        } = self;
        let record = writer
            .finish(&mut block, |_, block, tag| store.take(block, tag))
            .map_err(|error| stopped(&work, error))?;
        Ok(StoredPart {
            store,
            sealed: Sealed { record, work },
        })
    }
}

/// What is needed to read a part again. It has to stay in memory.
pub(crate) struct Sealed {
    record: record::Record<Memory>,
    work: StreamingWork,
}

impl Sealed {
    pub(crate) fn len(&self) -> u64 {
        self.record.len()
    }

    /// The work that one reading takes: for each block, of which an empty part
    /// has one, what the reader of a record charges.
    pub(crate) fn reading_work(&self) -> u64 {
        let blocks = self.len().div_ceil(BLOCK.get().into()).max(1);
        // No overflow: a part is no longer than what may be stored.
        65 * blocks + 3 * self.len()
    }

    /// Reads the part from `store`, to which it was written.
    pub(crate) fn reading<'r>(&'r self, store: Store<'r>) -> PartReading<'r> {
        let longest = usize::try_from(self.len()).map_or(BLOCK_LENGTH, |all| all.min(BLOCK_LENGTH));
        PartReading {
            store,
            sealed: self,
            reader: self.record.reader(),
            started: false,
            block: Zeroizing::new(vec![0; longest]),
        }
    }
}

/// A part that was written whole.
pub(crate) struct StoredPart<'s> {
    store: Store<'s>,
    sealed: Sealed,
}

impl StoredPart<'_> {
    pub(crate) fn len(&self) -> u64 {
        self.sealed.len()
    }

    pub(crate) fn reading_work(&self) -> u64 {
        self.sealed.reading_work()
    }

    pub(crate) fn reading(&mut self) -> PartReading<'_> {
        self.sealed.reading(self.store.within())
    }

    pub(crate) fn into_sealed(self) -> Sealed {
        self.sealed
    }
}

/// Reads a part from its start, as often as that is wanted.
pub(crate) struct PartReading<'r> {
    store: Store<'r>,
    sealed: &'r Sealed,
    reader: record::Reader<'r, Memory>,
    /// Whether the store is where `reader` is.
    started: bool,
    block: Zeroizing<Vec<u8>>,
}

impl PartReading<'_> {
    pub(crate) fn len(&self) -> u64 {
        self.sealed.len()
    }

    /// Lets the first piece come next again.
    pub(crate) fn restart(&mut self) {
        self.reader = self.sealed.record.reader();
        self.started = false;
    }

    /// The bytes that come next, exactly those written; `None` after the last.
    /// Nothing may be read after a failure.
    pub(crate) fn next_piece(&mut self) -> Result<Option<&[u8]>, StreamingError> {
        let storage = &mut *self.store.storage;
        if !self.started {
            storage.restart().map_err(StreamingError::Storage)?;
            self.started = true;
        }
        self.reader
            .read(&mut self.block, |_, buffer| {
                storage.read(buffer).map_err(StreamingError::Storage)
            })
            .map_err(|error| stopped(&self.sealed.work, error))
    }
}

/// A part lent to a provider, which is told that it failed but not why. After
/// a failure it stays failed.
pub(crate) struct Lent<T> {
    part: T,
    failure: Option<StreamingError>,
}

impl<T> Lent<T> {
    pub(crate) fn new(part: T) -> Self {
        Self {
            part,
            failure: None,
        }
    }

    /// The part, or why it failed.
    pub(crate) fn returned(self) -> Result<T, StreamingError> {
        match self.failure {
            Some(failure) => Err(failure),
            None => Ok(self.part),
        }
    }
}

impl StoredCiphertext for Lent<PartReading<'_>> {
    fn length(&self) -> u64 {
        self.part.len()
    }

    fn restart(&mut self) -> Result<(), ProviderError> {
        if self.failure.is_some() {
            return Err(ProviderError::LentStorage);
        }
        self.part.restart();
        Ok(())
    }

    fn next_piece(&mut self) -> Result<Option<&[u8]>, ProviderError> {
        if self.failure.is_some() {
            return Err(ProviderError::LentStorage);
        }
        self.part.next_piece().map_err(|error| {
            self.failure = Some(error);
            ProviderError::LentStorage
        })
    }
}

impl PlaintextWorkspace for Lent<RecordWriter<'_>> {
    fn write(&mut self, plaintext: &[u8]) -> Result<(), ProviderError> {
        if self.failure.is_none() {
            self.failure = self.part.push(plaintext).err();
        }
        match self.failure {
            Some(_) => Err(ProviderError::LentStorage),
            None => Ok(()),
        }
    }
}

fn stopped(work: &StreamingWork, error: record::Error<StreamingError>) -> StreamingError {
    use record::Error;
    match error {
        Error::Storage(error) => error,
        // A record allocates nothing, so what was refused is work.
        Error::Resource(_) => work.refused().into(),
        Error::ReadCount => {
            StreamingError::Storage("the storage reported more bytes than it was asked for".into())
        }
        Error::Truncated | Error::Trailing | Error::Crypto(_) => StreamingError::StorageChanged,
        Error::Closed | Error::BlockSize | Error::Overflow => {
            unreachable!("blocks have their size, and nothing follows a failure")
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests;
