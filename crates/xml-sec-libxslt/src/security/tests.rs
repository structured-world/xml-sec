use super::*;

// A new block restricts nothing (libxslt's xsltNewSecurityPrefs zeroes it).
#[test]
fn a_new_block_restricts_nothing() {
    let prefs = SecurityPrefs::default();
    for option in SecurityOption::ALL {
        assert_eq!(prefs.get(option), None, "{}", option.name());
    }
}

// Each option keeps its own check; clearing one leaves the others.
#[test]
fn options_keep_their_own_checks() {
    let mut prefs = SecurityPrefs::forbid_all();
    prefs.set(SecurityOption::ReadNetwork, Some(SecurityCheck::Allow));
    prefs.set(SecurityOption::WriteFile, None);
    assert_eq!(
        prefs.get(SecurityOption::ReadFile),
        Some(SecurityCheck::Forbid)
    );
    assert_eq!(
        prefs.get(SecurityOption::ReadNetwork),
        Some(SecurityCheck::Allow)
    );
    assert_eq!(prefs.get(SecurityOption::WriteFile), None);
    assert_eq!(
        prefs.get(SecurityOption::WriteNetwork),
        Some(SecurityCheck::Forbid)
    );
}

// The values are libxslt's xsltSecurityOption: 1 to 5, nothing else.
#[test]
fn option_values_are_libxslts() {
    assert_eq!(SecurityOption::try_from(1), Ok(SecurityOption::ReadFile));
    assert_eq!(
        SecurityOption::try_from(3),
        Ok(SecurityOption::CreateDirectory)
    );
    assert_eq!(
        SecurityOption::try_from(5),
        Ok(SecurityOption::WriteNetwork)
    );
    assert_eq!(SecurityOption::try_from(0), Err(UnknownOption(0)));
    assert_eq!(SecurityOption::try_from(6), Err(UnknownOption(6)));
}
