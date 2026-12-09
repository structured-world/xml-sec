use std::ffi::{c_char, c_int, c_void};

use super::*;

unsafe extern "C" fn custom(_sec: *mut c_void, _ctxt: *mut c_void, _value: *const c_char) -> c_int {
    -1
}

const READ_FILE: c_int = SecurityOption::ReadFile as c_int;
const READ_NETWORK: c_int = SecurityOption::ReadNetwork as c_int;

// What a C program sets is what it gets back, function pointers included, and
// the allow and forbid functions read as the fixed checks.
#[test]
fn set_and_get_round_trip_the_function_pointers() {
    let sec = xsNewSecurityPrefs();
    // SAFETY: a live block, released at the end.
    unsafe {
        assert!(xsGetSecurityPrefs(sec, READ_FILE).is_none());
        assert_eq!(
            xsSetSecurityPrefs(sec, READ_FILE, Some(xsSecurityForbid)),
            0
        );
        assert_eq!(xsSetSecurityPrefs(sec, READ_NETWORK, Some(custom)), 0);
        let forbid = xsGetSecurityPrefs(sec, READ_FILE).unwrap();
        assert!(std::ptr::fn_addr_eq(
            forbid,
            xsSecurityForbid as CheckFunction
        ));
        let own = xsGetSecurityPrefs(sec, READ_NETWORK).unwrap();
        assert!(std::ptr::fn_addr_eq(own, custom as CheckFunction));
        let prefs = read(sec).unwrap();
        assert_eq!(
            prefs.get(SecurityOption::ReadFile),
            Some(SecurityCheck::Forbid)
        );
        assert!(matches!(
            prefs.get(SecurityOption::ReadNetwork),
            Some(SecurityCheck::Custom(_))
        ));
        assert_eq!(xsSetSecurityPrefs(sec, READ_FILE, None), 0);
        assert!(xsGetSecurityPrefs(sec, READ_FILE).is_none());
        xsFreeSecurityPrefs(sec);
    }
}

// Null blocks and unknown options fail as libxslt's do: -1 or null.
#[test]
fn null_blocks_and_unknown_options_are_refused() {
    let sec = xsNewSecurityPrefs();
    // SAFETY: null, or a live block released at the end.
    unsafe {
        assert_eq!(
            xsSetSecurityPrefs(std::ptr::null_mut(), READ_FILE, Some(xsSecurityAllow)),
            -1
        );
        assert_eq!(xsSetSecurityPrefs(sec, 0, Some(xsSecurityAllow)), -1);
        assert_eq!(xsSetSecurityPrefs(sec, 6, Some(xsSecurityAllow)), -1);
        assert!(xsGetSecurityPrefs(std::ptr::null(), READ_FILE).is_none());
        assert!(xsGetSecurityPrefs(sec, 9).is_none());
        assert_eq!(read(std::ptr::null()), None);
        xsFreeSecurityPrefs(std::ptr::null_mut());
        xsFreeSecurityPrefs(sec);
    }
}

// The fixed checks answer as libxslt's: allow 1, forbid 0.
#[test]
fn the_fixed_checks_answer_one_and_zero() {
    let none = std::ptr::null_mut();
    // SAFETY: the checks read no argument.
    unsafe {
        assert_eq!(xsSecurityAllow(none, none, std::ptr::null()), 1);
        assert_eq!(xsSecurityForbid(none, none, std::ptr::null()), 0);
    }
}

// The default is the pointer set, not a copy.
#[test]
fn the_default_is_the_pointer_set() {
    let sec = xsNewSecurityPrefs();
    let before = xsGetDefaultSecurityPrefs();
    // SAFETY: the block stays live while it is the default.
    unsafe {
        xsSetDefaultSecurityPrefs(sec);
        assert_eq!(xsGetDefaultSecurityPrefs(), sec);
        xsSetDefaultSecurityPrefs(before);
        xsFreeSecurityPrefs(sec);
    }
    assert_eq!(xsGetDefaultSecurityPrefs(), before);
}
