//! The choice of the format, with one that is implemented outside the SDK.
#![expect(clippy::expect_used, reason = "a fixture that fails is a test failure")]

use std::sync::Arc;

use signature_sdk::contracts::{BoxedDocument, Document, Format, Operation, Recognition, Request};
use signature_sdk::{
    Context, Error, FormatId, Memory, MemoryAccount, PolicyProfile, Report, RustCryptoProvider,
    Trust, Utc, Validator, Work, xades,
};

const NOTE: FormatId = FormatId::new("note");
const UNSIGNED: &[u8] = b"<note/>";

/// A format of notes that carry no signatures. `prefix` begins one.
struct Notes {
    id: FormatId,
    prefix: &'static [u8],
}

struct Note(FormatId);

impl<W: Work> Format<W, Context, Report> for Notes {
    fn id(&self) -> FormatId {
        self.id
    }

    fn recognize<'d>(
        &'d self,
        input: &'d [u8],
        operation: &Operation<'_, W>,
    ) -> Result<Recognition<BoxedDocument<'d, W, Context, Report>>, Error> {
        operation.work().charge_work(1)?;
        Ok(match input.strip_prefix(self.prefix) {
            None => Recognition::No,
            Some(rest) if rest.ends_with(b"!") => Recognition::Unreadable("it ends".into()),
            Some(_) => Recognition::Recognized(Box::new(Note(self.id))),
        })
    }
}

impl<W: Work> Document<W, Context, Report> for Note {
    fn validate(
        &self,
        _: &Context,
        _: &Request<'_>,
        operation: &Operation<'_, W>,
    ) -> Result<Report, Error> {
        Ok(Report::new(self.0, operation.work().memory().vector()))
    }
}

fn trust() -> Trust {
    Trust::new(
        Vec::new(),
        Utc::new(0, 4_102_444_800, Vec::new()).expect("a period"),
    )
}

fn with_notes(prefix: &'static [u8]) -> Validator {
    Validator::new(RustCryptoProvider, PolicyProfile::Xades, trust())
        .and_then(|validator| validator.with_format(Notes { id: NOTE, prefix }))
        .expect("two formats")
}

fn run(validator: &Validator, document: &[u8], id: Option<FormatId>) -> Result<FormatId, Error> {
    let work = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
    let validation = validator.validate(document).at(1_800_000_000);
    let validation = match id {
        Some(id) => validation.as_format(id),
        None => validation,
    };
    validation.execute(&work).map(|report| report.format())
}

#[test]
fn the_bytes_tell_the_format() {
    let validator = with_notes(b"note:");
    assert_eq!(run(&validator, UNSIGNED, None).expect("XML"), xades::XADES);
    assert_eq!(run(&validator, b"note: x", None).expect("a note"), NOTE);
}

#[test]
fn a_document_no_format_reads_is_not_called_unsigned() {
    let error = run(&with_notes(b"note:"), b"%PDF-1.7", None).expect_err("no format");
    assert!(matches!(error, Error::UnknownFormat), "{error:?}");
    let error = run(&with_notes(b"note:"), b"", None).expect_err("no format");
    assert!(matches!(error, Error::UnknownFormat), "{error:?}");
}

#[test]
fn a_document_of_two_formats_needs_a_choice() {
    let validator = with_notes(b"<note");
    let error = run(&validator, UNSIGNED, None).expect_err("two formats");
    assert!(
        matches!(error, Error::Ambiguous { first, second } if (first, second) == (xades::XADES, NOTE)),
        "{error:?}"
    );
    for id in [xades::XADES, NOTE] {
        assert_eq!(run(&validator, UNSIGNED, Some(id)).expect("chosen"), id);
    }
}

#[test]
fn a_selected_format_is_the_only_one_tried() {
    let validator = with_notes(b"note:");
    let error = run(&validator, b"note: x", Some(xades::XADES)).expect_err("no XML");
    assert!(
        matches!(error, Error::NotThisFormat(xades::XADES)),
        "{error:?}"
    );
    let other = FormatId::new("cades");
    let error = run(&validator, UNSIGNED, Some(other)).expect_err("no such format");
    assert!(
        matches!(error, Error::FormatUnavailable(id) if id == other),
        "{error:?}"
    );
}

#[test]
fn a_document_that_does_not_read_keeps_its_cause() {
    let validator = with_notes(b"note:");
    for (document, id) in [(&b"<note>"[..], xades::XADES), (b"note: x!", NOTE)] {
        for selected in [None, Some(id)] {
            let error = run(&validator, document, selected).expect_err("it does not read");
            let Error::Unreadable { format, cause } = error else {
                panic!("{error:?}");
            };
            assert_eq!(format, id);
            assert_ne!(cause.to_string(), "");
        }
    }
    // What one format cannot read, another can.
    let validator = with_notes(b"<note");
    assert_eq!(run(&validator, b"<note>", None).expect("a note"), NOTE);
}

#[test]
fn a_name_belongs_to_one_format() {
    let twice = with_notes(b"note:").with_format(Notes {
        id: NOTE,
        prefix: b"",
    });
    assert!(matches!(twice.err(), Some(Error::Invalid(_))));
}

#[test]
fn a_validator_serves_many_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<Validator>();
}
