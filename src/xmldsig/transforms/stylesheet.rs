//! The resources an XSLT transform's stylesheet reads (`xsl:import`,
//! `xsl:include`, `document()`), supplied by the operation's caller.
//!
//! The core opens no file or URL: a stylesheet reads only what the caller's
//! [`StylesheetResources`] gives it, at the external locations the
//! operation's policy admits
//! ([`UriPolicy::stylesheet_resources`](crate::policy::UriPolicy::stylesheet_resources)),
//! within the operation's external-resource limits.

use alloc::vec::Vec;

/// Why a stylesheet reads a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StylesheetResourcePurpose {
    /// A module `xsl:import` names.
    Import,
    /// A module `xsl:include` names.
    Include,
    /// A document `document()` reads.
    Document,
}

/// The caller refused a stylesheet's read: the operation fails with a typed
/// policy refusal, and the read is not attempted again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StylesheetResourceRefused;

/// The source of the resources an XSLT transform's stylesheets read, which an
/// operation's caller supplies (for example
/// [`VerifyContext::stylesheet_resources`](crate::xmldsig::VerifyContext::stylesheet_resources)).
///
/// The core asks for a resource only at an external location the operation's
/// policy admits, by the URI resolved against the stylesheet's or source's
/// base, and tells the source the most octets the operation can still take
/// of it (`most`): a longer resource is refused, whatever its length, and its
/// octets are not kept. The resource's bytes count against the operation's
/// external-resource limits, together with its external `Reference` resources.
///
/// # Examples
///
/// ```
/// use xml_sec::xmldsig::transforms::{
///     StylesheetResourcePurpose, StylesheetResourceRefused, StylesheetResources,
/// };
///
/// struct Catalog;
///
/// impl StylesheetResources for Catalog {
///     fn read(
///         &self,
///         uri: &str,
///         _purpose: StylesheetResourcePurpose,
///         _most: usize,
///     ) -> Result<Option<Vec<u8>>, StylesheetResourceRefused> {
///         Ok((uri == "names.xml").then(|| b"<names><name>a</name></names>".to_vec()))
///     }
/// }
///
/// let catalog = Catalog;
/// assert_eq!(
///     catalog.read("names.xml", StylesheetResourcePurpose::Document, 64),
///     Ok(Some(b"<names><name>a</name></names>".to_vec()))
/// );
/// assert_eq!(
///     catalog.read("other.xml", StylesheetResourcePurpose::Document, 64),
///     Ok(None)
/// );
/// ```
pub trait StylesheetResources: Send + Sync {
    /// The octets of the resource `uri` names, read for `purpose`, of which
    /// the operation can take `most`; `Ok(None)` when the source has no such
    /// resource. A `document()` of an unavailable resource is the empty
    /// node-set (XSLT 1.0 section 12.1); an unavailable module fails the
    /// stylesheet.
    ///
    /// # Errors
    /// [`StylesheetResourceRefused`] when the caller refuses the read.
    fn read(
        &self,
        uri: &str,
        purpose: StylesheetResourcePurpose,
        most: usize,
    ) -> Result<Option<Vec<u8>>, StylesheetResourceRefused>;
}
