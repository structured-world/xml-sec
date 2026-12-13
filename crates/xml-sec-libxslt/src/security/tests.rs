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

// xsltCheckRead names a URL without "://" a local file by the URL itself,
// unparsed: even text that is no URI (a space) reaches the file check.
#[test]
fn a_url_without_a_scheme_separator_is_read_as_a_file_named_by_itself() {
    assert_eq!(
        read_target("data/a b.xml"),
        Some((SecurityOption::ReadFile, Some(b"data/a b.xml".to_vec())))
    );
    assert_eq!(
        read_target("urn:example:payload"),
        Some((
            SecurityOption::ReadFile,
            Some(b"urn:example:payload".to_vec())
        ))
    );
}

// A file URI is checked by its unescaped path; a file URI without a path
// gives the check a null value, as libxml2's parsed URI has no path.
#[test]
fn a_file_uri_is_read_as_a_file_named_by_its_unescaped_path() {
    assert_eq!(
        read_target("file:///tmp/a%20b.xml?q#f"),
        Some((SecurityOption::ReadFile, Some(b"/tmp/a b.xml".to_vec())))
    );
    assert_eq!(
        read_target("file://host"),
        Some((SecurityOption::ReadFile, None))
    );
    // A relative reference holding "://" past its first segment has no scheme.
    assert_eq!(
        read_target("dir/x://y"),
        Some((SecurityOption::ReadFile, Some(b"dir/x://y".to_vec())))
    );
}

// Any other scheme, the scheme "file" in another case included (libxslt
// compares it exactly), is a network read checked by the whole URL.
#[test]
fn another_scheme_is_a_network_read_named_by_the_url() {
    for url in ["https://example.org/a.xml", "FILE:///tmp/a.xml"] {
        assert_eq!(
            read_target(url),
            Some((SecurityOption::ReadNetwork, Some(url.as_bytes().to_vec()))),
            "{url}"
        );
    }
}

// A URL with "://" that is no URI fails, as xsltCheckRead's -1: an unescaped
// space, a non-ASCII character or a broken escape.
#[test]
fn a_url_with_a_scheme_separator_that_is_no_uri_fails() {
    for url in [
        "https://example.org/a b.xml",
        "https://example.org/\u{e9}.xml",
        "https://example.org/%2",
        "https://example.org/%zz",
    ] {
        assert_eq!(read_target(url), None, "{url}");
    }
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
