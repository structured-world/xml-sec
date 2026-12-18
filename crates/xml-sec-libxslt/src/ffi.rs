//! The C boundary: the crate's only `unsafe` code. `SAFETY.md` records the
//! invariants every `unsafe` block relies on.
//!
//! Our functions shaped like libxslt's security preference functions,
//! exported under the `xs` prefix (`include/xs_xslt.h`). A block C code holds
//! is a [`SecurityPrefs`] the library allocated; `xsltSecurityPrefsPtr` is
//! incomplete in the header, so C code never reads its fields.

use std::ffi::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicPtr, Ordering};

use crate::security::{
    CheckFunction, ReadDecision, SecurityCheck, SecurityOption, SecurityPrefs, read_target,
};

#[cfg(test)]
mod tests;

/// The application-wide default block (`xsltSetDefaultSecurityPrefs`): the
/// pointer the caller set, not a copy, as in libxslt.
static DEFAULT: AtomicPtr<SecurityPrefs> = AtomicPtr::new(std::ptr::null_mut());

/// The check a C function pointer stands for: our allow and forbid functions
/// are the two fixed checks, any other function the caller's own.
fn check_of(function: CheckFunction) -> SecurityCheck {
    if std::ptr::fn_addr_eq(function, xsSecurityAllow as CheckFunction) {
        SecurityCheck::Allow
    } else if std::ptr::fn_addr_eq(function, xsSecurityForbid as CheckFunction) {
        SecurityCheck::Forbid
    } else {
        SecurityCheck::Custom(function)
    }
}

/// The C function pointer of `check`, the inverse of [`check_of`].
fn function_of(check: SecurityCheck) -> CheckFunction {
    match check {
        SecurityCheck::Allow => xsSecurityAllow,
        SecurityCheck::Forbid => xsSecurityForbid,
        SecurityCheck::Custom(function) => function,
    }
}

/// A copy of the block `sec` points to, or `None` for null.
///
/// # Safety
/// `sec` is null or a live block [`xsNewSecurityPrefs`] returned.
#[must_use]
pub unsafe fn read(sec: *const SecurityPrefs) -> Option<SecurityPrefs> {
    // SAFETY: null or a live block, by the caller's contract.
    unsafe { sec.as_ref() }.copied()
}

/// `xsNewSecurityPrefs` (libxslt's `xsltNewSecurityPrefs`): a new block that
/// restricts nothing, released with [`xsFreeSecurityPrefs`], or null when
/// memory is exhausted, as libxslt returns null.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn xsNewSecurityPrefs() -> *mut SecurityPrefs {
    // `try_reserve_exact` reports exhaustion instead of aborting as
    // `Box::new` would. A one-element boxed slice has the layout of the
    // block, so `Box::from_raw` on the element pointer releases it.
    let mut block = Vec::new();
    if block.try_reserve_exact(1).is_err() {
        return std::ptr::null_mut();
    }
    block.push(SecurityPrefs::default());
    Box::into_raw(block.into_boxed_slice()).cast::<SecurityPrefs>()
}

/// `xsFreeSecurityPrefs` (`xsltFreeSecurityPrefs`): releases `sec`; null is
/// ignored.
///
/// # Safety
/// `sec` is null or a live block [`xsNewSecurityPrefs`] returned, released
/// once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xsFreeSecurityPrefs(sec: *mut SecurityPrefs) {
    if !sec.is_null() {
        // SAFETY: a block `xsNewSecurityPrefs` boxed, by the caller's contract.
        drop(unsafe { Box::from_raw(sec) });
    }
}

/// `xsSetSecurityPrefs` (`xsltSetSecurityPrefs`): sets the check of `option`
/// in `sec`; a null `func` leaves the option unrestricted. Returns 0, or -1
/// for a null block or a value that names no option.
///
/// # Safety
/// `sec` is null or a live block [`xsNewSecurityPrefs`] returned; `func` is
/// null or a function of [`CheckFunction`]'s type.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xsSetSecurityPrefs(
    sec: *mut SecurityPrefs,
    option: c_int,
    func: Option<CheckFunction>,
) -> c_int {
    // SAFETY: null or a live block, by the caller's contract.
    let (Some(prefs), Ok(option)) = (unsafe { sec.as_mut() }, SecurityOption::try_from(option))
    else {
        return -1;
    };
    prefs.set(option, func.map(check_of));
    0
}

/// `xsGetSecurityPrefs` (`xsltGetSecurityPrefs`): the check function of
/// `option` in `sec`, or null when it is unrestricted, `sec` is null or
/// `option` names no option.
///
/// # Safety
/// `sec` is null or a live block [`xsNewSecurityPrefs`] returned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xsGetSecurityPrefs(
    sec: *const SecurityPrefs,
    option: c_int,
) -> Option<CheckFunction> {
    let option = SecurityOption::try_from(option).ok()?;
    // SAFETY: by the caller's contract.
    unsafe { read(sec) }?.get(option).map(function_of)
}

/// `xsSetDefaultSecurityPrefs` (`xsltSetDefaultSecurityPrefs`): makes `sec`
/// the application-wide default block. The pointer is kept, not copied, so
/// the caller keeps it alive while it is the default.
///
/// # Safety
/// `sec` is null or a block that stays live while it is the default.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xsSetDefaultSecurityPrefs(sec: *mut SecurityPrefs) {
    DEFAULT.store(sec, Ordering::Release);
}

/// `xsGetDefaultSecurityPrefs` (`xsltGetDefaultSecurityPrefs`): the
/// application-wide default block, or null when none was set.
#[unsafe(no_mangle)]
#[must_use]
pub extern "C" fn xsGetDefaultSecurityPrefs() -> *mut SecurityPrefs {
    DEFAULT.load(Ordering::Acquire)
}

/// libxslt's `xsltCheckRead` for reading `url` under `prefs`: the check of
/// the option [`read_target`] names decides, and an option without a check
/// allows. A caller's function receives `sec` as the block, no transformation
/// context, and the value as a C string cut at its first NUL, as C code sees
/// it; only its 0 refuses, as libxslt counts any other answer as allowing.
///
/// # Safety
/// `sec` is the block `prefs` was read from, or null; a caller's function in
/// `prefs` is callable with it.
#[must_use]
pub unsafe fn check_read(
    prefs: &SecurityPrefs,
    sec: *mut SecurityPrefs,
    url: &str,
) -> ReadDecision {
    let Some((option, value)) = read_target(url) else {
        return ReadDecision::Failed;
    };
    match prefs.get(option) {
        None | Some(SecurityCheck::Allow) => ReadDecision::Allowed,
        Some(SecurityCheck::Forbid) => ReadDecision::Refused(option),
        Some(SecurityCheck::Custom(function)) => {
            let text = value.map(|mut bytes| {
                if let Some(nul) = bytes.iter().position(|byte| *byte == 0) {
                    bytes.truncate(nul);
                }
                bytes.push(0);
                bytes
            });
            let pointer = text
                .as_ref()
                .map_or(std::ptr::null(), |bytes| bytes.as_ptr().cast::<c_char>());
            // No transformation context exists to pass, for a module load or
            // a runtime document() read alike: the header documents that a
            // check cannot tell the two apart by it.
            // SAFETY: the caller's check with its block, no context and a
            // NUL-terminated value (or null) that outlives the call.
            match unsafe { function(sec.cast(), std::ptr::null_mut(), pointer) } {
                0 => ReadDecision::Refused(option),
                _ => ReadDecision::Allowed,
            }
        }
    }
}

/// `xsSecurityAllow` (`xsltSecurityAllow`): the check that allows every
/// access. Returns 1.
///
/// # Safety
/// Callable with any arguments; it reads none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xsSecurityAllow(
    _sec: *mut c_void,
    _ctxt: *mut c_void,
    _value: *const c_char,
) -> c_int {
    1
}

/// `xsSecurityForbid` (`xsltSecurityForbid`): the check that forbids every
/// access. Returns 0.
///
/// # Safety
/// Callable with any arguments; it reads none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xsSecurityForbid(
    _sec: *mut c_void,
    _ctxt: *mut c_void,
    _value: *const c_char,
) -> c_int {
    0
}
