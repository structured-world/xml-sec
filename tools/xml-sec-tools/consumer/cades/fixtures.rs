//! The stored documents, the answers of the signer and of the time-stamping
//! authority, and the results the application has to reproduce.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use structured_asn1::memory::{Memory, MemoryAccount};
use structured_asn1::{Element, Parser, Reader};
use structured_cms::SignedData;

/// What another party is asked for.
#[derive(Clone, Copy)]
pub enum Request {
    Signature,
    Timestamp,
}

pub struct Fixtures {
    directory: PathBuf,
    /// The command that answers requests while the fixtures are made. Without
    /// one the stored answers and results are used.
    recorder: Option<String>,
}

impl Fixtures {
    pub fn from_arguments() -> Self {
        let mut arguments = std::env::args().skip(1);
        let directory = arguments.next().expect("the directory of the fixtures");
        Self {
            directory: directory.into(),
            recorder: arguments.next(),
        }
    }

    pub fn read(&self, name: &str) -> Vec<u8> {
        let path = self.directory.join(name);
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    }

    /// The answer to `request`, stored as `name`.
    pub fn answer(&self, kind: Request, name: &str, request: &[u8]) -> Vec<u8> {
        if let Some(recorder) = &self.recorder {
            let asked = Path::new("request.bin");
            std::fs::write(asked, request).expect("the request is written");
            let status = Command::new(recorder)
                .arg("answer")
                .arg(match kind {
                    Request::Signature => "signature",
                    Request::Timestamp => "timestamp",
                })
                .arg(asked.canonicalize().expect("the request is there"))
                .arg(self.directory.join(name))
                .status()
                .expect("the recorder starts");
            assert!(status.success(), "{name}: {status}");
        }
        self.read(name)
    }

    /// Requires `result` to be the one stored as `name`, which OpenSSL
    /// verified when the fixtures were made.
    pub fn reproduce(&self, name: &str, result: &[u8]) {
        if self.recorder.is_some() {
            std::fs::write(self.directory.join(name), result).expect("the result is written");
        }
        assert!(self.read(name) == result, "{name} is another signature");
    }
}

pub fn account(work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 22, work)))
}

/// The only element of `bytes`, and the reader it belongs to.
pub fn element<'a>(parser: &'a Parser, bytes: &'a [u8]) -> (Reader<'a>, Element<'a>) {
    let mut reader = parser.read(bytes, 0).expect("a source");
    let element = reader.next_element().expect("DER").expect("one element");
    (reader, element)
}

pub fn signed_data<'a>(parser: &'a Parser, bytes: &'a [u8]) -> (SignedData<'a>, Reader<'a>) {
    let message = SignedData::read(parser, bytes, 0).expect("a CMS signature");
    (message, parser.read(bytes, 0).expect("a source"))
}
