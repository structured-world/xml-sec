//! A signature format written against the contract alone, with a report of its
//! own: it needs neither the SDK nor any existing format.

use std::sync::Arc;

use signature_sdk_contracts::memory::{Memory, MemoryAccount, Work};
use signature_sdk_contracts::{
    BoxedDocument, Document, Error, Evidence, Format, FormatId, Operation, Recognition, Request,
};

/// Lines, of which those that begin with `signed:` count as signed.
struct Lines;

struct Text<'d>(&'d str);

impl<W: Work> Format<W, (), usize> for Lines {
    fn id(&self) -> FormatId {
        FormatId::new("lines")
    }

    fn recognize<'d>(
        &'d self,
        input: &'d [u8],
        operation: &Operation<'_, W>,
    ) -> Result<Recognition<BoxedDocument<'d, W, (), usize>>, Error> {
        operation.work().charge_work(input.len() as u64)?;
        Ok(match std::str::from_utf8(input) {
            Ok(text) => Recognition::Recognized(Box::new(Text(text))),
            Err(_) => Recognition::No,
        })
    }
}

impl<W: Work> Document<W, (), usize> for Text<'_> {
    fn validate(
        &self,
        (): &(),
        _: &Request<'_>,
        operation: &Operation<'_, W>,
    ) -> Result<usize, Error> {
        operation.checkpoint()?;
        let signed = |line: &&str| line.starts_with("signed:");
        Ok(self.0.lines().filter(signed).count())
    }
}

fn main() {
    let work = Memory::new(Arc::new(MemoryAccount::new(1 << 10, 1 << 10)));
    let operation = Operation::new(&work, None);
    let request = Request {
        at: 0,
        detached: &[],
        evidence: Evidence::default(),
    };
    let format: &dyn Format<Memory, (), usize> = &Lines;
    let document = match format.recognize(b"a\nsigned:b\n", &operation) {
        Ok(Recognition::Recognized(document)) => document,
        _ => panic!("text is recognized"),
    };
    let count = document
        .validate(&(), &request, &operation)
        .expect("the count");
    assert_eq!(count, 1);
    println!("the contract alone: a format with its own report");
}
