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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StylesheetResourceRefused {
    /// Octets the source transferred before it refused, none when it refused
    /// before reading. They count against the operation's external-resource
    /// limits as a failed read's do; more than `most` refuses the resource as
    /// too long.
    pub read: usize,
}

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
///     StylesheetResource, StylesheetResourcePurpose, StylesheetResourceRefused,
///     StylesheetResources,
/// };
///
/// struct Catalog;
///
/// const NAMES: &[u8] = b"<names><name>a</name></names>";
///
/// impl StylesheetResources for Catalog {
///     fn read(
///         &self,
///         uri: &str,
///         _purpose: StylesheetResourcePurpose,
///         most: usize,
///     ) -> Result<StylesheetResource, StylesheetResourceRefused> {
///         if uri != "names.xml" {
///             return Ok(StylesheetResource::Missing { read: 0 });
///         }
///         // An entry longer than the operation can take is refused before
///         // it is copied.
///         if NAMES.len() > most {
///             return Err(StylesheetResourceRefused { read: 0 });
///         }
///         Ok(StylesheetResource::Found(NAMES.to_vec()))
///     }
/// }
///
/// let catalog = Catalog;
/// assert_eq!(
///     catalog.read("names.xml", StylesheetResourcePurpose::Document, 64),
///     Ok(StylesheetResource::Found(NAMES.to_vec()))
/// );
/// assert_eq!(
///     catalog.read("names.xml", StylesheetResourcePurpose::Document, 1),
///     Err(StylesheetResourceRefused { read: 0 })
/// );
/// assert_eq!(
///     catalog.read("other.xml", StylesheetResourcePurpose::Document, 64),
///     Ok(StylesheetResource::Missing { read: 0 })
/// );
/// ```
pub trait StylesheetResources: Send + Sync {
    /// The resource `uri` names, read for `purpose`, of which the operation
    /// can take `most` octets. A `document()` of a missing resource is the
    /// empty node-set (XSLT 1.0 section 12.1); a missing module fails the
    /// stylesheet.
    ///
    /// The operation counts what the source reports after the read returns,
    /// so it can refuse a result past `most` but cannot stop a transfer that
    /// already happened: a source bounds its own I/O to `most` octets (one
    /// more tells it the resource is too long) and reports every octet it
    /// transferred.
    ///
    /// # Errors
    /// [`StylesheetResourceRefused`] when the caller refuses the read, with
    /// the octets it transferred before refusing.
    fn read(
        &self,
        uri: &str,
        purpose: StylesheetResourcePurpose,
        most: usize,
    ) -> Result<StylesheetResource, StylesheetResourceRefused>;
}

/// What a [`StylesheetResources`] read gives the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StylesheetResource {
    /// The resource's octets; more than `most` refuses it.
    Found(Vec<u8>),
    /// The source has no such resource, or its read failed after
    /// transferring `read` octets. Those octets are spent from the
    /// operation's external-resource allowance as a found resource's are,
    /// so later reads are offered less. Up to `most` the resource is only
    /// missing (an empty `document()` node-set, an unavailable module) and
    /// the operation goes on; more than `most` refuses the resource as too
    /// long, and a read past what the allowance holds ends the operation's
    /// external reads, which may still finish work needing no more of them.
    Missing {
        /// Octets transferred before the read failed.
        read: usize,
    },
}
