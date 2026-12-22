//! An application's side of an `ASiC` container: `structured-asic` reads the
//! ZIP, resolves a Reference URI to a member name and checks the member's
//! bytes; the signature library only asks for a key and receives octets.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use structured_asic::uri::{Part, Target, resolve};
use structured_asic::zip::Archive;
use structured_asic::{Limits, Session};
use structured_asn1::memory::{Memory, Work};
use structured_asn1::range::{RangeSource, ReadError, Stamp};
use structured_asn1::source::Snapshot;

/// The signature file every package here holds.
pub(crate) const SIGNATURES: &str = "META-INF/signatures.xml";

/// Run a future over resident bytes, which never waits.
fn finish<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a read of resident bytes waited"),
    }
}

/// The bytes of a container.
pub(crate) struct Package(pub(crate) Vec<u8>);

impl RangeSource for Package {
    type Document = usize;
    type Generation = ();
    type Error = Infallible;

    fn stamp(&self) -> Stamp<usize, ()> {
        Stamp {
            snapshot: Snapshot {
                document: self.0.as_ptr().addr(),
                generation: (),
            },
            length: self.0.len() as u64,
        }
    }

    fn read_at<'q, W: Work + 'q>(
        &'q self,
        offset: u64,
        output: &'q mut [u8],
        _work: &'q W,
    ) -> impl Future<Output = Result<usize, ReadError<Infallible>>> {
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|offset| self.0.get(offset..))
            .unwrap_or_default();
        let count = rest.len().min(output.len());
        output[..count].copy_from_slice(&rest[..count]);
        std::future::ready(Ok(count))
    }
}

impl Package {
    /// A ZIP of stored `members` in order; names may repeat.
    pub(crate) fn new(members: &[(&str, &[u8])]) -> Self {
        let mut bytes = Vec::new();
        let mut directory = Vec::new();
        for (name, data) in members {
            let offset = length(&bytes);
            // APPNOTE 4.3.7 and 4.3.12: the fields the local header and the
            // central entry share, for a stored member with a UTF-8 name.
            let mut shared = Vec::new();
            for field in [20_u16, 0x800, 0, 0, 0x5c21] {
                shared.extend_from_slice(&field.to_le_bytes());
            }
            for field in [crc32fast::hash(data), length(data), length(data)] {
                shared.extend_from_slice(&field.to_le_bytes());
            }
            let name_length = u16::try_from(name.len()).expect("a short name");
            shared.extend_from_slice(&name_length.to_le_bytes());
            shared.extend_from_slice(&[0; 2]);

            bytes.extend_from_slice(b"PK\x03\x04");
            bytes.extend_from_slice(&shared);
            bytes.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(data);

            directory.extend_from_slice(b"PK\x01\x02");
            directory.extend_from_slice(&20_u16.to_le_bytes());
            directory.extend_from_slice(&shared);
            // Comment length, disk, internal and external attributes.
            directory.extend_from_slice(&[0; 10]);
            directory.extend_from_slice(&offset.to_le_bytes());
            directory.extend_from_slice(name.as_bytes());
        }
        let count = u16::try_from(members.len()).expect("a small package");
        let start = length(&bytes);
        bytes.extend_from_slice(&directory);
        bytes.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(&length(&directory).to_le_bytes());
        bytes.extend_from_slice(&start.to_le_bytes());
        bytes.extend_from_slice(&[0; 2]);
        Self(bytes)
    }

    /// Change the stored bytes `from` to `to` without their CRC, as damage
    /// in storage does.
    pub(crate) fn damage(&mut self, from: &[u8], to: &[u8]) {
        assert_eq!(from.len(), to.len(), "damage keeps the length");
        let at = self
            .0
            .windows(from.len())
            .position(|window| window == from)
            .expect("the bytes are stored");
        self.0[at..at + to.len()].copy_from_slice(to);
    }

    /// Open the package, one made here, and run `operation` over its members.
    pub(crate) fn open<R>(&self, work: &Memory, operation: impl FnOnce(&Members<'_>) -> R) -> R {
        self.try_open(work, operation).expect("the package reads")
    }

    /// [`Self::open`] for bytes of any origin, which may be no container.
    pub(crate) fn try_open<R>(
        &self,
        work: &Memory,
        operation: impl FnOnce(&Members<'_>) -> R,
    ) -> Result<R, String> {
        let session = Session::new(Limits::default(), work.clone());
        let archive = finish(Archive::read(self, &session, work))
            .map_err(|error| format!("no readable container: {error:?}"))?;
        Ok(operation(&Members {
            archive: &archive,
            work,
            read: RefCell::default(),
        }))
    }
}

fn length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).expect("a small package")
}

/// The members of an open package as an operation's external resources.
pub(crate) struct Members<'a> {
    archive: &'a Archive<'a, Package>,
    work: &'a Memory,
    /// The names of the members read, in order.
    read: RefCell<Vec<String>>,
}

impl Members<'_> {
    /// The member the whole-resource `key` names, by its ZIP name: EN 319
    /// 162-1 A.6 resolves a Reference of `META-INF/signatures.xml` against
    /// the package root. `None` outside the package, for a part of a member,
    /// where no single member has the name, and where the lookup fails (the
    /// memory account is spent): nothing can be served then.
    fn select(&self, key: &str) -> Option<structured_asic::zip::Member<'_, '_, Package>> {
        let target = resolve(SIGNATURES.as_bytes(), key, self.work).ok()?;
        let Target::Member {
            name,
            part: Part::Whole,
        } = target
        else {
            return None;
        };
        let names = self.archive.find(name.as_ref(), self.work).ok()?;
        if names.len() != 1 {
            return None;
        }
        names.member(0, self.work).ok()?
    }

    /// The octets under `key` for an operation that takes at most `most`.
    pub(crate) fn fetch(&self, key: &str, most: usize) -> Result<Vec<u8>, usize> {
        let member = self.select(key).ok_or(0_usize)?;
        // A longer member is refused by its declared length, not inflated.
        let declared = usize::try_from(member.decoded_length()).unwrap_or(usize::MAX);
        if declared > most {
            return Err(declared);
        }
        let name = String::from_utf8_lossy(member.name()).into_owned();
        self.read.borrow_mut().push(name);
        // `read_bytes` ends in the CRC check: damaged bytes are never served.
        finish(member.read_bytes(self.work))
            .map(|bytes| bytes.to_vec())
            .map_err(|_| declared)
    }

    /// The resources a signer supplies for the URIs it writes.
    pub(crate) fn resources<'k>(
        &self,
        keys: impl IntoIterator<Item = &'k str>,
    ) -> BTreeMap<String, Vec<u8>> {
        keys.into_iter()
            .map(|key| {
                let bytes = self.fetch(key, usize::MAX).expect("a readable member");
                (key.to_owned(), bytes)
            })
            .collect()
    }

    /// The names of the members read so far, in order.
    pub(crate) fn read(&self) -> Vec<String> {
        self.read.borrow().clone()
    }
}
