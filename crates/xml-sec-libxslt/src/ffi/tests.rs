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

/// The value a recording check last received, and the block it was given.
static SEEN: std::sync::Mutex<Option<(usize, Option<Vec<u8>>)>> = std::sync::Mutex::new(None);

unsafe extern "C" fn recording(sec: *mut c_void, ctxt: *mut c_void, value: *const c_char) -> c_int {
    assert!(ctxt.is_null(), "no transformation context is passed");
    let value = (!value.is_null()).then(|| {
        // SAFETY: a NUL-terminated value, by check_read's contract.
        unsafe { std::ffi::CStr::from_ptr(value) }
            .to_bytes()
            .to_vec()
    });
    let refuse = value.as_deref() == Some(b"/secret.xml".as_slice());
    *SEEN.lock().unwrap() = Some((sec.addr(), value));
    c_int::from(!refuse)
}

// check_read decides as xsltCheckRead: an unset option allows, the fixed
// checks allow or refuse, a failed parse fails, and a caller's function gets
// the block, no context and the value (cut at a NUL); only its 0 refuses.
#[test]
fn check_read_follows_xslt_check_read() {
    let mut prefs = SecurityPrefs::default();
    let sec = std::ptr::from_mut(&mut prefs);
    let decide = |prefs: &SecurityPrefs, url| {
        // SAFETY: `sec` is the block `prefs` copies; the checks are ours.
        unsafe { check_read(prefs, sec, url) }
    };
    assert_eq!(decide(&prefs, "a.xml"), ReadDecision::Allowed);
    let mut copy = prefs;
    copy.set(SecurityOption::ReadFile, Some(SecurityCheck::Forbid));
    copy.set(SecurityOption::ReadNetwork, Some(SecurityCheck::Allow));
    assert_eq!(
        decide(&copy, "a.xml"),
        ReadDecision::Refused(SecurityOption::ReadFile)
    );
    assert_eq!(decide(&copy, "https://e/a.xml"), ReadDecision::Allowed);
    assert_eq!(decide(&copy, "https://e/a b.xml"), ReadDecision::Failed);

    copy.set(
        SecurityOption::ReadFile,
        Some(SecurityCheck::Custom(recording)),
    );
    assert_eq!(
        decide(&copy, "file:///secret.xml"),
        ReadDecision::Refused(SecurityOption::ReadFile)
    );
    assert_eq!(
        *SEEN.lock().unwrap(),
        Some((sec.addr(), Some(b"/secret.xml".to_vec())))
    );
    assert_eq!(decide(&copy, "file:///a%00b.xml"), ReadDecision::Allowed);
    assert_eq!(
        *SEEN.lock().unwrap(),
        Some((sec.addr(), Some(b"/a".to_vec())))
    );
    assert_eq!(decide(&copy, "file://host"), ReadDecision::Allowed);
    assert_eq!(*SEEN.lock().unwrap(), Some((sec.addr(), None)));

    // -1 is not a refusal for libxslt.
    copy.set(
        SecurityOption::ReadFile,
        Some(SecurityCheck::Custom(custom)),
    );
    assert_eq!(decide(&copy, "a.xml"), ReadDecision::Allowed);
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
