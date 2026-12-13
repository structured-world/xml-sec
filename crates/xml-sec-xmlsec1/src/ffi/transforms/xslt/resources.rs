//! What a stylesheet reads (`xsl:import`, `xsl:include`, `document()`).
//!
//! libxmlsec1 lets libxslt read the files and URLs a stylesheet names when
//! the XSLT security preferences allow it. This library reads them only from
//! the bytes the caller added to the operation's context and through the
//! input callbacks the caller registered, after the read check of the
//! library's preference block, in libxslt's `xsltCheckRead` order. The core
//! decides first whether the policy admits the resource's location and how
//! many octets the operation can still take of it.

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
    /// The library's preference block as the operation found it.
    prefs: SecurityPrefs,
    /// That block, handed to a caller's check as libxslt hands its own.
    block: *mut SecurityPrefs,
    /// The bytes the caller added to the operation's context.
    supplied: Option<SuppliedBytes>,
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
    let block = LIBRARY_PREFS.load(Ordering::Acquire);
    // SAFETY: null or the library's own live block. Without one the library
    // is not initialized, and nothing may be read.
    let prefs = unsafe { block.as_ref() }
        .copied()
        .unwrap_or_else(SecurityPrefs::forbid_all);
    Arc::new(CallbackSource {
        prefs,
        block,
        supplied,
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

impl StylesheetResources for CallbackSource {
    fn read(
        &self,
        uri: &str,
        _purpose: StylesheetResourcePurpose,
        most: usize,
    ) -> Result<StylesheetResource, StylesheetResourceRefused> {
        // SAFETY: the block the preferences were copied from; a caller's
        // check in it is the caller's function.
        match unsafe { check_read(&self.prefs, self.block, uri) } {
            ReadDecision::Allowed => {}
            ReadDecision::Refused(_) | ReadDecision::Failed => {
                return Err(StylesheetResourceRefused);
            }
        }
        let supplied = self.supplied.and_then(|supplied| {
            // SAFETY: the operation that handed the bytes still holds them.
            unsafe { supplied.map() }.get(uri)
        });
        if let Some(bytes) = supplied {
            // One octet past what the operation can take is enough to refuse
            // the resource; the rest is not copied.
            let end = most
                .checked_add(1)
                .map_or(bytes.len(), |room| room.min(bytes.len()));
            return Ok(StylesheetResource::Found(bytes[..end].to_vec()));
        }
        // SAFETY: an operation runs while the callback list is unchanged.
        Ok(match unsafe { read_bounded(uri, most) } {
            Ok(bytes) => StylesheetResource::Found(bytes),
            Err(read) => StylesheetResource::Missing { read },
        })
    }
}
