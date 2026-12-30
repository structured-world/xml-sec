//! What the registries of key-data and transform klasses share: a registered
//! name, `Algorithm` or element names one klass, so a second klass claiming it
//! is refused, and the klasses are handed out ordered by name.
//!
//! The registries are lists a caller may read and extend itself, so a claim is
//! looked for in the list rather than in an index beside it, which such a
//! caller would leave behind. Klasses are registered once per process, and a
//! registry holds about a hundred of them.

use std::ffi::{CStr, c_char, c_int, c_void};

use super::errors::{self, Here};
use super::list::{XmlSecPtrList, xmlSecPtrListAdd};
use super::tree::xmlStrEqual;

#[cfg(test)]
pub(crate) mod tests;

/// One text a registry finds its klasses by.
pub(crate) struct Claim<K: 'static> {
    /// The step of libxmlsec1 that refuses a taken one.
    pub(crate) here: Here,
    /// The name of that step.
    pub(crate) step: &'static CStr,
    /// Whether both klasses claim the same.
    pub(crate) shared: fn(&K, &K) -> bool,
    /// The refusal of the klass that comes second.
    pub(crate) refusal: fn(&K) -> String,
}

/// How a registry takes a klass.
pub(crate) struct Rules<K: 'static> {
    /// The step of libxmlsec1 that adds one.
    pub(crate) add: Here,
    /// The reason code of a taken claim.
    pub(crate) taken: c_int,
    /// What a klass claims, in the order it is checked.
    pub(crate) claims: &'static [Claim<K>],
}

/// Whether two klasses have the same text; a klass without one shares none.
///
/// # Safety
/// Both are null or NUL-terminated.
pub(crate) unsafe fn same_text(left: *const u8, right: *const u8) -> bool {
    // SAFETY: by the caller's contract.
    !left.is_null() && unsafe { xmlStrEqual(left, right) } != 0
}

/// The items of `list`; none for null.
///
/// # Safety
/// `list` is null or a list that is not changed while the items are read.
pub(crate) unsafe fn items<'a, K>(list: *const XmlSecPtrList) -> &'a [*const K] {
    // SAFETY: by the caller's contract `used` items are stored at `data`,
    // which is null when there are none.
    unsafe {
        match list.as_ref() {
            Some(list) if !list.data.is_null() => {
                std::slice::from_raw_parts(list.data.cast(), list.used)
            }
            _ => &[],
        }
    }
}

/// Whether `list` holds the klass `id`.
///
/// # Safety
/// As for [`items`].
pub(crate) unsafe fn holds<K>(list: *const XmlSecPtrList, id: *const K) -> bool {
    // SAFETY: by the caller's contract.
    unsafe { items(list) }.contains(&id)
}

/// Adds the klass `id`, named `name`, to `list` unless it is there already;
/// `false`, after libxmlsec1's reports, when another klass has one of its
/// claims or the list cannot take it.
///
/// # Safety
/// `list` is a registry of `K` klasses; `id` is a klass that outlives its
/// registration.
pub(crate) unsafe fn add<K>(
    list: *mut XmlSecPtrList,
    id: *const K,
    name: *const c_char,
    rules: &Rules<K>,
) -> bool {
    // SAFETY: by the caller's contract; the items are klasses or null.
    unsafe {
        if holds(list, id) {
            return true;
        }
        let klass = &*id;
        for claim in rules.claims {
            let taken = items::<K>(list)
                .iter()
                .filter_map(|other| other.as_ref())
                .any(|other| (claim.shared)(klass, other));
            if taken {
                errors::report(
                    claim.here,
                    name,
                    std::ptr::null(),
                    rules.taken,
                    &(claim.refusal)(klass),
                );
                errors::internal(rules.add, name, claim.step);
                return false;
            }
        }
        if xmlSecPtrListAdd(list, id.cast_mut().cast::<c_void>()) < 0 {
            errors::internal(rules.add, name, c"xmlSecPtrListAdd");
            return false;
        }
        true
    }
}

/// Orders `klasses` by the bytes of their names, as a caller receives them.
///
/// # Safety
/// `klasses` are klasses whose `name` is NUL-terminated.
pub(crate) unsafe fn sort_by_name<K>(klasses: &mut [*const K], name: fn(&K) -> *const u8) {
    // SAFETY: by the caller's contract.
    let text = |id: *const K| unsafe { CStr::from_ptr(name(&*id).cast()) };
    klasses.sort_unstable_by(|left, right| text(*left).cmp(text(*right)));
}
