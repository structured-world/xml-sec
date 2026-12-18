//! What a stylesheet reads (`xsl:import`, `xsl:include`, `document()`).
//!
//! libxmlsec1 lets libxslt read the files and URLs a stylesheet names when
//! the XSLT security preferences allow it. This library reads them only from
//! the bytes the caller added to the operation's context and through the
//! input callbacks the caller registered, after the read check of the
//! library's preference block, in libxslt's `xsltCheckRead` order. The core
//! decides whether the policy admits the resource's location, how many
//! octets the operation can still take of it, and charges every octet read.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use xml_sec::xmldsig::{
    StylesheetResource, StylesheetResourcePurpose, StylesheetResourceRefused, StylesheetResources,
};
use xml_sec_libxslt::ffi::check_read;
use xml_sec_libxslt::security::{ReadDecision, SecurityPrefs};

use super::super::super::resources::SuppliedBytes;
use super::super::io::read_bounded;
use super::LIBRARY_PREFS;

#[cfg(test)]
mod tests;

/// The stylesheet resources of one operation.
struct CallbackSource {
    /// The library's preference block as the operation found it, null when
    /// the library is not initialized. Each read consults it as it is then,
    /// as libxslt consults the block its transformation holds, and hands it
    /// to a caller's check.
    block: *mut SecurityPrefs,
    /// The bytes the caller added to the operation's context.
    supplied: Option<SuppliedBytes>,
    /// Set once a read of the operation outside the core, a Reference read a
    /// context limit refused, ended the operation's reads: nothing more is
    /// read through the callbacks.
    ended: Option<Arc<std::sync::atomic::AtomicBool>>,
}

// SAFETY: the core reads a stylesheet resource synchronously, on the thread
// of the operation that built the source, and drops the source before the
// operation ends; the supplied bytes stay live and unchanged while that
// operation holds its reading of them, and the library's block while the
// library is initialized, which libxmlsec1 requires around every operation.
unsafe impl Send for CallbackSource {}
// SAFETY: as for `Send`; the source changes no state of its own.
unsafe impl Sync for CallbackSource {}

/// The source of an operation that reads the bytes `supplied` the caller
/// added to its context, or none.
///
/// # Safety
/// The source is used only during the operation that holds the reading of
/// `supplied`, on its thread.
pub(crate) unsafe fn source(supplied: Option<SuppliedBytes>) -> Arc<dyn StylesheetResources> {
    Arc::new(CallbackSource {
        block: LIBRARY_PREFS.load(Ordering::Acquire),
        supplied,
        ended: None,
    })
}

/// The source of an operation holding `reading` of its context's added
/// bytes, or none.
///
/// # Safety
/// The source is used only during that operation, while it holds `reading`.
pub(crate) unsafe fn source_reading(
    reading: Option<&super::super::super::resources::Reading>,
) -> Arc<dyn StylesheetResources> {
    // SAFETY: by the caller's contract.
    unsafe { source(reading.map(SuppliedBytes::of)) }
}

/// [`source_reading`] for an operation whose reads outside the core set
/// `ended` when a limit of theirs ends its reads: a stylesheet read after
/// that is refused before any callback is asked.
///
/// # Safety
/// As [`source_reading`].
pub(crate) unsafe fn source_reading_until(
    reading: Option<&super::super::super::resources::Reading>,
    ended: Arc<std::sync::atomic::AtomicBool>,
) -> Arc<dyn StylesheetResources> {
    Arc::new(CallbackSource {
        block: LIBRARY_PREFS.load(Ordering::Acquire),
        supplied: reading.map(SuppliedBytes::of),
        ended: Some(ended),
    })
}

impl StylesheetResources for CallbackSource {
    fn read(
        &self,
        uri: &str,
        _purpose: StylesheetResourcePurpose,
        most: usize,
    ) -> Result<StylesheetResource, StylesheetResourceRefused> {
        // A limit that refused a read of the operation outside the core
        // ended its reads: the core is told the read is refused, which ends
        // the stylesheets' reads too, and no callback is asked.
        if self
            .ended
            .as_ref()
            .is_some_and(|ended| ended.load(Ordering::Acquire))
        {
            return Err(StylesheetResourceRefused { read: 0 });
        }
        // A copy of the block as it is now, so a caller's check may change
        // the block while it runs; without a block the library is not
        // initialized, and nothing may be read.
        // SAFETY: null or the library's own block, live while the library
        // is initialized, which libxmlsec1 requires around every operation.
        let prefs = unsafe { self.block.as_ref() }
            .copied()
            .unwrap_or_else(SecurityPrefs::forbid_all);
        // SAFETY: the block the preferences were copied from; a caller's
        // check in it is the caller's function.
        match unsafe { check_read(&prefs, self.block, uri) } {
            ReadDecision::Allowed => {}
            ReadDecision::Refused(_) | ReadDecision::Failed => {
                // Refused before anything was read.
                return Err(StylesheetResourceRefused { read: 0 });
            }
        }
        let supplied = self.supplied.and_then(|supplied| {
            // SAFETY: the operation that handed the bytes still holds them.
            unsafe { supplied.map() }.get(uri)
        });
        // The core's `most` is what the operation can still take, and the
        // core charges every octet transferred, of a failed read too.
        let read = if let Some(bytes) = supplied {
            // One octet past what the operation can take is enough for the
            // core to refuse the resource; the rest is not copied.
            let end = most
                .checked_add(1)
                .map_or(bytes.len(), |past| past.min(bytes.len()));
            Ok(bytes[..end].to_vec())
        } else {
            // SAFETY: an operation runs while the callback list is unchanged.
            unsafe { read_bounded(uri, most) }
        };
        Ok(match read {
            Ok(bytes) => StylesheetResource::Found(bytes),
            Err(read) => StylesheetResource::Missing { read },
        })
    }
}
