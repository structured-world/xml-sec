//! What the caller supplies about one document.

/// One signed object that is not inside the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detached<'r> {
    /// Its name, as the signature refers to it.
    pub name: &'r str,
    /// Its bytes.
    pub bytes: &'r [u8],
}

/// Certificates and revocation data the caller obtained itself, all DER. They
/// add to what the document carries and establish no trust.
#[derive(Debug, Clone, Copy, Default)]
pub struct Evidence<'r> {
    /// Certificates a path may use.
    pub certificates: &'r [&'r [u8]],
    /// Certificate revocation lists.
    pub crls: &'r [&'r [u8]],
    /// `OCSPResponse` values.
    pub ocsp_responses: &'r [&'r [u8]],
}

/// The request of one validation.
#[derive(Debug, Clone, Copy)]
pub struct Request<'r> {
    /// The current time of the validation, in seconds since 1970 UTC.
    pub at: i64,
    /// The signed objects outside the document.
    pub detached: &'r [Detached<'r>],
    /// Further evidence.
    pub evidence: Evidence<'r>,
}
