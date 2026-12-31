//! A signature format of another crate. Its only dependency is the SDK without
//! default features, so no built-in format is compiled.

use std::sync::Arc;

use structured_signature::format::{
    BoxedDocument, Document, Format, FormatId, Operation, Recognition, Request,
};
use structured_signature::{Error, Memory, MemoryAccount, Report, Trust, Utc, Validator, Work};

const LINES: FormatId = FormatId::new("lines");

/// Text documents, none of which is signed.
struct Lines;

struct Text<'d>(&'d str);

impl<W: Work> Format<W> for Lines {
    fn id(&self) -> FormatId {
        LINES
    }

    fn recognize<'d>(
        &'d self,
        input: &'d [u8],
        operation: &Operation<'_, W>,
    ) -> Result<Recognition<BoxedDocument<'d, W>>, Error> {
        operation.work().charge_work(input.len() as u64)?;
        Ok(match std::str::from_utf8(input) {
            Ok(text) => Recognition::Recognized(Box::new(Text(text))),
            Err(_) => Recognition::No,
        })
    }
}

impl<W: Work> Document<W> for Text<'_> {
    fn validate(
        &self,
        _: &Trust,
        request: &Request<'_>,
        operation: &Operation<'_, W>,
    ) -> Result<Report, Error> {
        assert_eq!((self.0, request.at), ("text", 1));
        operation.checkpoint()?;
        Ok(Report::new(LINES, operation.work().memory().vector()))
    }
}

fn main() {
    let utc = Utc::new(0, 86_400, Vec::new()).expect("a period");
    let validator = Validator::without_formats(Trust::new(Vec::new(), utc))
        .with_format(Lines)
        .expect("one format");
    let account = Memory::new(Arc::new(MemoryAccount::new(1 << 10, 1 << 10)));
    let report = validator.validate(b"text").at(1).execute(&account);
    let report = report.expect("the validation completes");
    assert_eq!(report.format(), LINES);
    assert!(report.signatures().is_empty());
    let other = validator.validate(b"\xFF").at(1).execute(&account);
    assert!(matches!(other, Err(Error::UnknownFormat)));
    println!("a format of another crate, without the built-in ones");
}
