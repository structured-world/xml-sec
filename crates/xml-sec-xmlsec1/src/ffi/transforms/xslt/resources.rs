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
    /// The library's preference block as the operation found it, null when
    /// the library is not initialized. Each read consults it as it is then,
    /// as libxslt consults the block its transformation holds, and hands it
    /// to a caller's check.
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
    ledger: Arc<Ledger>,
}

/// One operation's account of its external reads, kept by every reader of
/// the operation: the core charges only what it receives, so octets of a
/// failed or refused read, and resources read ahead of the core, are known
/// here alone.
#[derive(Default)]
pub(crate) struct Ledger {
    /// Every octet the operation's reads moved or reserved, the core
    /// charging them yet or not.
    moved: AtomicUsize,
    /// A read refused for a resource limit ends the operation's reads.
    refused: std::sync::atomic::AtomicBool,
}

impl Ledger {
    /// A ledger opened with `moved` octets already spent.
    pub(crate) fn opened(moved: usize) -> Arc<Self> {
        Arc::new(Self {
            moved: AtomicUsize::new(moved),
            refused: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The octets moved so far.
    pub(crate) fn moved(&self) -> usize {
        self.moved.load(Ordering::Acquire)
    }

    /// Counts `octets` more moved.
    pub(crate) fn add(&self, octets: usize) {
        self.moved.fetch_add(octets, Ordering::AcqRel);
    }

    /// Whether a read was refused for a resource limit.
    pub(crate) fn refused(&self) -> bool {
        self.refused.load(Ordering::Acquire)
    }

    /// Ends the operation's reads after a refusal for a resource limit.
    pub(crate) fn refuse(&self) {
        self.refused.store(true, Ordering::Release);
    }

    /// What the reads left of `total`; `None` once they went past it.
    pub(crate) fn left_of(&self, total: usize) -> Option<usize> {
        total.checked_sub(self.moved())
    }
}

impl Room {
    /// The room left of `total` once `spent` octets were read.
    pub(crate) fn after(total: usize, spent: usize) -> Self {
        Self::sharing(total, Ledger::opened(spent))
    }

    /// The room under `total` of an operation whose reads keep `ledger`.
    pub(crate) fn sharing(total: usize, ledger: Arc<Ledger>) -> Self {
        Self { total, ledger }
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
    Arc::new(CallbackSource {
        block: LIBRARY_PREFS.load(Ordering::Acquire),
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
                return Err(StylesheetResourceRefused);
            }
        }
        // The core's `most` leaves out resources the operation read before it
        // ran and charges later, and octets of reads it never charges; every
        // read, of added bytes or through the callbacks, stays within what
        // those reads left of the total too.
        let cap = match &self.room {
            None => most,
            // A read refused for a limit ended the operation's reads.
            Some(room) if room.ledger.refused() => return Err(StylesheetResourceRefused),
            // Past the total nothing is left: a read stops one octet past it.
            Some(room) => room.ledger.left_of(room.total).unwrap_or(0).min(most),
        };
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
        if let Some(room) = &self.room {
            // Every octet moved counts, of a refused resource too, which the
            // core never charges: one past the room leaves nothing for later
            // reads.
            room.ledger.add(transferred);
            // Past what the core can take, the core refuses the resource as
            // longer than it; past the room alone, the refusal is this one,
            // and it ends the operation's reads as the core's would.
            if transferred > cap && cap < most {
                room.ledger.refuse();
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
