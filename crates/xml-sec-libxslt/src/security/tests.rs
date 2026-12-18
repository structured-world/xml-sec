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

// The authority must parse as RFC 3986 section 3.2 says before its path is
// taken: libxml2's xmlParseURI rejects a non-digit port, an unclosed or
// malformed IP literal and a reg-name holding a gen-delim, so xsltCheckRead
// fails rather than checking a path the URI does not have.
#[test]
fn a_url_whose_authority_is_malformed_fails() {
    for url in [
        "file://host:bad/x",
        "file://host:80x/x",
        "file://[::1/x",
        "file://[::1]x/x",
        "file://ho[st/x",
        "file://a@b@c/x",
        "https://example.org:8o/a.xml",
        // libxml2's xmlParse3986Port takes at least one digit and at most INT_MAX.
        "file://host:/x",
        "file://host:2147483648/x",
    ] {
        assert_eq!(read_target(url), None, "{url}");
    }
    // Well-formed authorities still yield their path.
    for (url, path) in [
        ("file://host:8080/x", b"/x".as_slice()),
        ("file://user:pw@host/x", b"/x"),
        ("file://[::1]:80/x", b"/x"),
        ("file://[v1.x]/x", b"/x"),
        ("file://host:2147483647/x", b"/x"),
        ("file://%41host/x", b"/x"),
    ] {
        assert_eq!(
            read_target(url),
            Some((SecurityOption::ReadFile, Some(path.to_vec()))),
            "{url}"
        );
    }
}

// Each component holds only its own characters (RFC 3986 sections 3.3 to
// 3.5): brackets belong to an IP literal in the authority, and a fragment
// holds no second `#`. libxml2's xmlParseURI rejects them elsewhere, so
// xsltCheckRead fails instead of checking a path the URI does not have.
#[test]
fn a_url_with_a_character_its_component_does_not_allow_fails() {
    for url in [
        "file:///safe[bad.xml",
        "file:///safe]bad.xml",
        "https://example.org/a.xml?q[1]",
        "https://example.org/a.xml#f#g",
    ] {
        assert_eq!(read_target(url), None, "{url}");
    }
    // Their own characters still parse: `:` and `@` in a path, `/` and `?` in
    // a query and a fragment.
    assert_eq!(
        read_target("file:///a:b@c.xml?q=/x?y#f/z?w"),
        Some((SecurityOption::ReadFile, Some(b"/a:b@c.xml".to_vec())))
    );
}

// libxml2 departs from RFC 3986 in two places xsltCheckRead sees: a fragment
// may hold "[" and "]", which XPointer scheme selection uses, and an IP
// literal is whatever lies between "[" and "]", empty or not. Such a URL is
// checked, as libxslt checks it, rather than failing.
#[test]
fn a_url_libxml2_reads_past_rfc_3986_is_checked() {
    for url in [
        "https://example.org/a.xml#f[1]",
        "http://[]/x",
        "http://[a/b#c]/x",
    ] {
        assert_eq!(
            read_target(url),
            Some((SecurityOption::ReadNetwork, Some(url.as_bytes().to_vec()))),
            "{url}"
        );
    }
    for url in ["file://[]/x", "file://[a/b?c]/x", "file://u@[ ]:1/x#[y]"] {
        assert_eq!(
            read_target(url),
            Some((SecurityOption::ReadFile, Some(b"/x".to_vec()))),
            "{url}"
        );
    }
}

// Without a scheme the reference is relative, and its first segment holds no
// `:` (RFC 3986 section 4.2, path-noscheme): libxml2's xmlParseURI rejects
// `1x://host/x`, whose `1x` is no scheme, so xsltCheckRead fails. A `:` in a
// later segment is a relative path's own character.
#[test]
fn a_relative_reference_with_a_colon_in_its_first_segment_fails() {
    for url in ["1x://host/x", "a_b://host/x", "x y:/a://b"] {
        assert_eq!(read_target(url), None, "{url}");
    }
    assert_eq!(
        read_target("dir/x://y"),
        Some((SecurityOption::ReadFile, Some(b"dir/x://y".to_vec())))
    );
    assert_eq!(
        read_target("/dir/x://y"),
        Some((SecurityOption::ReadFile, Some(b"/dir/x://y".to_vec())))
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
