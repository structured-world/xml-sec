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
use std::sync::atomic::{AtomicUsize, Ordering};

use xml_sec::xmldsig::{
    StylesheetResource, StylesheetResourcePurpose, StylesheetResourceRefused, StylesheetResources,
};
use xml_sec_libxslt::ffi::check_read;
use xml_sec_libxslt::security::{ReadDecision, SecurityPrefs};

use super::super::super::errors::{self, here};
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
    /// What the operation's stylesheet reads may still take, when it read
    /// resources the core has not charged yet.
    room: Option<Room>,
}

/// The octets an operation's stylesheet reads, of added bytes or through the
/// callbacks, may still take under its total.
pub(crate) struct Room {
    /// The operation's external-resource total.
    total: usize,
    /// What its earlier reads left of it.
    left: AtomicUsize,
    /// Octets the operation's own reads took that the core never charges
    /// (reads that failed), shared with those reads as they run.
    uncharged: Arc<AtomicUsize>,
}

impl Room {
    /// The room left of `total` once `spent` octets were read.
    pub(crate) fn after(total: usize, spent: usize) -> Self {
        Self {
            total,
            // Reads past the total were refused, so nothing is left then.
            left: AtomicUsize::new(total.saturating_sub(spent)),
            uncharged: Arc::default(),
        }
    }

    /// The room under `total` of an operation whose own reads count in
    /// `uncharged` the octets the core never charges.
    pub(crate) fn beside(total: usize, uncharged: Arc<AtomicUsize>) -> Self {
        Self {
            total,
            left: AtomicUsize::new(total),
            uncharged,
        }
    }

    /// What a read offered `most` by the core may take.
    fn cap(&self, most: usize) -> (usize, usize) {
        let left = self.left.load(Ordering::Acquire);
        // The core's `most` leaves out what it never charges; past it nothing
        // is left.
        let core = most.saturating_sub(self.uncharged.load(Ordering::Acquire));
        (left, left.min(core))
    }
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
/// added to its context, or none, and reads within `room` when the operation
/// read resources the core charges later.
///
/// # Safety
/// The source is used only during the operation that holds the reading of
/// `supplied`, on its thread.
pub(crate) unsafe fn source(
    supplied: Option<SuppliedBytes>,
    room: Option<Room>,
) -> Arc<dyn StylesheetResources> {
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
        room,
    })
}

/// The source of an operation holding `reading` of its context's added
/// bytes, or none, within `room` as [`source`] takes it.
///
/// # Safety
/// The source is used only during that operation, while it holds `reading`.
pub(crate) unsafe fn source_reading(
    reading: Option<&super::super::super::resources::Reading>,
    room: Option<Room>,
) -> Arc<dyn StylesheetResources> {
    // SAFETY: by the caller's contract.
    unsafe { source(reading.map(SuppliedBytes::of), room) }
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
        // The core's `most` leaves out resources the operation read before it
        // ran and charges later, and octets of reads it never charges; every
        // read, of added bytes or through the callbacks, stays within what
        // those reads left too.
        let (left, cap) = self.room.as_ref().map_or((None, most), |room| {
            let (left, cap) = room.cap(most);
            (Some(left), cap)
        });
        let supplied = self.supplied.and_then(|supplied| {
            // SAFETY: the operation that handed the bytes still holds them.
            unsafe { supplied.map() }.get(uri)
        });
        let read = if let Some(bytes) = supplied {
            // One octet past what the operation can take is enough to refuse
            // the resource; the rest is not copied.
            let end = cap
                .checked_add(1)
                .map_or(bytes.len(), |past| past.min(bytes.len()));
            Ok(bytes[..end].to_vec())
        } else {
            // SAFETY: an operation runs while the callback list is unchanged.
            unsafe { read_bounded(uri, cap) }
        };
        let transferred = match &read {
            Ok(bytes) => bytes.len(),
            Err(read) => *read,
        };
        if let (Some(room), Some(left)) = (&self.room, left) {
            // A read stops one octet past the room, which then has nothing left.
            room.left
                .store(left.saturating_sub(transferred), Ordering::Release);
            // Past what the core can take, the core refuses the resource as
            // longer than it; past the room alone, the refusal is this one.
            if transferred > cap && cap < most {
                // The core charges nothing of a refused resource, so its
                // octets, one past the room, leave none for later reads.
                room.uncharged.fetch_add(transferred, Ordering::AcqRel);
                errors::limit_exceeded(
                    here!("xsltCheckRead"),
                    std::ptr::null(),
                    "max_external_resource_total_bytes",
                    room.total,
                );
                return Err(StylesheetResourceRefused);
            }
        }
        Ok(match read {
            Ok(bytes) => StylesheetResource::Found(bytes),
            Err(read) => StylesheetResource::Missing { read },
        })
    }
}
