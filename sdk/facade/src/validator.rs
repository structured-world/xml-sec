//! The validator, its request and the choice of the format.

use alloc::boxed::Box;
use alloc::vec::Vec;

use signature_sdk_contracts::ades::{Constraints, Context, Report, Trust};
use signature_sdk_contracts::memory::{Memory, Work};
use signature_sdk_contracts::{
    BoxedDocument, Cancellation, Detached, Error, Evidence, Format, FormatId, Operation,
    Recognition, Request,
};

type Composed<W> = Box<dyn Format<W, Context, Report> + Send + Sync>;
type Opened<'d, W> = BoxedDocument<'d, W, Context, Report>;

/// Validates signed documents against one trust snapshot and one policy.
///
/// It holds configuration only, so one validator serves any number of
/// documents and threads. A change of trust or policy is a new validator:
/// an operation never sees two of them.
pub struct Validator<W: Work = Memory> {
    formats: Vec<Composed<W>>,
    context: Context,
}

#[cfg(feature = "xades")]
impl<W: Work> Validator<W> {
    /// A validator of every format this crate is built with, each under its
    /// policy `profile`, that trusts what `trust` says.
    ///
    /// # Errors
    /// [`Error::Incomplete`] when `provider` cannot carry out the profile.
    pub fn new(
        provider: impl signature_sdk_xades::CryptoProvider + 'static,
        profile: signature_sdk_xades::PolicyProfile,
        trust: Trust,
    ) -> Result<Self, Error> {
        let xades = signature_sdk_xades::Xades::new(alloc::sync::Arc::new(provider), profile)?;
        Self::without_formats(trust).with_format(xades)
    }
}

impl<W: Work> Validator<W> {
    /// A validator that knows no format yet.
    #[must_use]
    pub fn without_formats(trust: Trust) -> Self {
        Self {
            formats: Vec::new(),
            context: Context {
                trust,
                constraints: Constraints::default(),
            },
        }
    }

    /// The validator with `format` too, which can come from any crate.
    ///
    /// # Errors
    /// [`Error::Invalid`] when a format of that name is there already.
    pub fn with_format(
        mut self,
        format: impl Format<W, Context, Report> + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        if self.format(format.id()).is_some() {
            return Err(Error::Invalid("two formats have the same name"));
        }
        self.formats.push(Box::new(format));
        Ok(self)
    }

    /// The validator with `constraints` in place of the default ones.
    #[must_use]
    pub fn with_constraints(mut self, constraints: Constraints) -> Self {
        self.context.constraints = constraints;
        self
    }

    /// Begin the validation of `document`.
    pub fn validate<'v>(&'v self, document: &'v [u8]) -> SignedInput<'v, W> {
        SignedInput {
            validator: self,
            document,
        }
    }

    fn format(&self, id: FormatId) -> Option<&Composed<W>> {
        self.formats.iter().find(|format| format.id() == id)
    }

    /// Read `document` as the format `id`.
    fn read_as<'v>(
        &'v self,
        id: FormatId,
        document: &'v [u8],
        operation: &Operation<'_, W>,
    ) -> Result<Opened<'v, W>, Error> {
        let format = self.format(id).ok_or(Error::FormatUnavailable(id))?;
        match format.recognize(document, operation)? {
            Recognition::Recognized(document) => Ok(document),
            Recognition::No => Err(Error::NotThisFormat(id)),
            Recognition::Unreadable(cause) => Err(Error::Unreadable { format: id, cause }),
        }
    }

    /// Read `document` as the one format that recognizes it.
    fn read<'v>(
        &'v self,
        document: &'v [u8],
        operation: &Operation<'_, W>,
    ) -> Result<Opened<'v, W>, Error> {
        let mut recognized: Option<(FormatId, Opened<'v, W>)> = None;
        let mut unreadable = None;
        for format in &self.formats {
            operation.checkpoint()?;
            let id = format.id();
            match (format.recognize(document, operation)?, &recognized) {
                (Recognition::Recognized(_), Some((first, _))) => {
                    return Err(Error::Ambiguous {
                        first: *first,
                        second: id,
                    });
                }
                (Recognition::Recognized(document), None) => recognized = Some((id, document)),
                (Recognition::Unreadable(cause), _) => {
                    unreadable.get_or_insert(Error::Unreadable { format: id, cause });
                }
                (Recognition::No, _) => {}
            }
        }
        match recognized {
            Some((_, document)) => Ok(document),
            None => Err(unreadable.unwrap_or(Error::UnknownFormat)),
        }
    }
}

/// A document whose validation still needs its time.
#[must_use = "a validation runs when it is executed"]
pub struct SignedInput<'v, W: Work = Memory> {
    validator: &'v Validator<W>,
    document: &'v [u8],
}

impl<'v, W: Work> SignedInput<'v, W> {
    /// Validate as of `seconds` since 1970 UTC, which the application reads
    /// from a clock it trusts.
    pub fn at(self, seconds: i64) -> Validation<'v, W> {
        Validation {
            validator: self.validator,
            document: self.document,
            format: None,
            cancellation: None,
            request: Request {
                at: seconds,
                detached: &[],
                evidence: Evidence::default(),
            },
        }
    }
}

/// One validation, ready to run.
#[must_use = "a validation runs when it is executed"]
pub struct Validation<'v, W: Work = Memory> {
    validator: &'v Validator<W>,
    document: &'v [u8],
    format: Option<FormatId>,
    cancellation: Option<&'v dyn Cancellation>,
    request: Request<'v>,
}

impl<'v, W: Work> Validation<'v, W> {
    /// Supply the signed objects that are not inside the document. One the
    /// signature names and that is not here is reported as missing.
    pub fn with_detached(mut self, objects: &'v [Detached<'v>]) -> Self {
        self.request.detached = objects;
        self
    }

    /// Supply further certificates and revocation data.
    pub fn with_evidence(mut self, evidence: Evidence<'v>) -> Self {
        self.request.evidence = evidence;
        self
    }

    /// Read the document as this format alone. Without it the format is told
    /// from the bytes.
    pub fn as_format(mut self, format: FormatId) -> Self {
        self.format = Some(format);
        self
    }

    /// Stop with [`Error::Cancelled`] once `cancellation` says so. It is asked
    /// between the steps of the validation: a step that runs is finished.
    pub fn cancelled_by(mut self, cancellation: &'v dyn Cancellation) -> Self {
        self.cancellation = Some(cancellation);
        self
    }

    /// Run it on the account of `work`. The report stays on that account.
    ///
    /// Certificate processing opens a further account under the limits of the
    /// policy, so the total can exceed `work` by those limits.
    ///
    /// # Errors
    /// What kept the validation from completing. An invalid signature is no
    /// error: the report says so.
    pub fn execute(self, work: &W) -> Result<Report, Error> {
        let operation = Operation::new(work, self.cancellation);
        operation.checkpoint()?;
        let document = match self.format {
            Some(id) => self.validator.read_as(id, self.document, &operation)?,
            None => self.validator.read(self.document, &operation)?,
        };
        operation.checkpoint()?;
        document.validate(&self.validator.context, &self.request, &operation)
    }
}
