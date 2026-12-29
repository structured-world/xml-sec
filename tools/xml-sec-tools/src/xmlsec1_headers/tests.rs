use super::{
    CALLER_NOTES, DOC_EDITS, HEADERS, LEDGER, TARGET, adapted, changed_strings, copy,
    declared_strings, differences, divergent_identifiers, installed_build, render,
};
use crate::test_support::read;

/// libxml2's includes become one include of the tree header, and a
/// function that reads a file is left out with a note, its continuation
/// lines included; every other line stays as it is.
#[test]
fn the_headers_take_the_tree_header_and_leave_out_file_readers() {
    let header = concat!(
        "#include <libxml/tree.h>\n",
        "#include <libxml/xpath.h>\n",
        "#include <xmlsec/exports.h>\n",
        "XMLSEC_EXPORT int xmlSecBufferReverse (xmlSecBufferPtr buf);\n",
        "XMLSEC_EXPORT int xmlSecBufferReadFile (xmlSecBufferPtr buf,\n",
        "                                        const char* filename);\n",
        "XMLSEC_EXPORT xmlDocPtr xmlSecParseFile (const char *filename);\n",
        "XMLSEC_EXPORT xmlDocPtr xmlSecParseFileX (const char *filename);\n",
    );
    let adapted = String::from_utf8(adapted(header.as_bytes()).expect("UTF-8")).expect("UTF-8");
    assert_eq!(
        adapted,
        concat!(
            "#include <xs_tree.h>\n",
            "#include <xmlsec/exports.h>\n",
            "XMLSEC_EXPORT int xmlSecBufferReverse (xmlSecBufferPtr buf);\n",
            "/* xmlSecBufferReadFile is not offered: the library reads no file; the caller passes the bytes. */\n",
            "/* xmlSecParseFile is not offered: the library reads no file; the caller passes the bytes. */\n",
            "XMLSEC_EXPORT xmlDocPtr xmlSecParseFileX (const char *filename);\n",
        )
    );
}

/// libxslt's includes become one include of the security preferences
/// header, kept inside the guard that selects them.
#[test]
fn the_headers_take_the_xslt_header_for_libxslts() {
    let header = concat!(
        "#ifndef XMLSEC_NO_XSLT\n",
        "#include <libxslt/security.h>\n",
        "#include <libxslt/xslt.h>\n",
        "#endif /* XMLSEC_NO_XSLT */\n",
    );
    let adapted = String::from_utf8(adapted(header.as_bytes()).expect("UTF-8")).expect("UTF-8");
    assert_eq!(
        adapted,
        concat!(
            "#ifndef XMLSEC_NO_XSLT\n",
            "#include <xs_xslt.h>\n",
            "#endif /* XMLSEC_NO_XSLT */\n",
        )
    );
}

/// A macro reading a field of an incomplete tree type would not compile:
/// it reads the field through the accessor instead.
#[test]
fn a_field_read_goes_through_the_accessor() {
    let header = concat!(
        "#define xmlSecNodeGetName(node) \\\n",
        "    (((node)) ? ((const char*)((node)->name)) : NULL)\n",
    );
    let adapted = String::from_utf8(adapted(header.as_bytes()).expect("UTF-8")).expect("UTF-8");
    assert_eq!(
        adapted,
        concat!(
            "#define xmlSecNodeGetName(node) \\\n",
            "    (((node)) ? ((const char*)xsNodeName(node)) : NULL)\n",
        )
    );
}

/// The library is built once, not by its consumer, so the header does not
/// promise that a compile-time define changes the default `KeyInfo` flags:
/// only the context's field does.
#[test]
fn the_default_flags_are_documented_as_a_runtime_setting() {
    let header = concat!(
        " * @details These flags are used when the key info context is created and can be\n",
        " * changed at compile time or at runtime by setting the flags field of the\n",
        " * xmlSecKeyInfoCtx struct.\n",
    );
    let adapted = String::from_utf8(adapted(header.as_bytes()).expect("UTF-8")).expect("UTF-8");
    assert_eq!(
        adapted,
        concat!(
            " * @details These flags are used when the key info context is created and can be\n",
            " * changed at runtime by setting the flags field of the\n",
            " * xmlSecKeyInfoCtx struct.\n",
        )
    );
}

/// The version check compares version numbers, and the struct layouts may
/// change under the same version, so no shipped header calls a version ABI
/// compatible.
#[test]
fn no_header_promises_binary_compatibility_by_version() {
    for header in HEADERS {
        let text = read(&format!("{TARGET}/{header}"));
        for (number, line) in text.lines().enumerate() {
            assert!(
                !line.contains("ABI compatible"),
                "{header}:{}: {line}",
                number + 1
            );
        }
    }
}

/// No shipped header promises that defining a constant while compiling an
/// application changes a default of the library, a header line upstream adds
/// later included; every restated line is one the headers have.
#[test]
fn no_header_offers_a_compile_time_default() {
    let headers = HEADERS.map(|header| (header, read(&format!("{TARGET}/{header}"))));
    for (header, text) in &headers {
        for (number, line) in text.lines().enumerate() {
            assert!(
                !line.contains("at compile"),
                "{header}:{}: {line}",
                number + 1
            );
        }
    }
    for (original, restated) in DOC_EDITS {
        let has = |wanted: &str| {
            headers
                .iter()
                .any(|(_, text)| text.lines().any(|line| line == wanted))
        };
        assert!(has(restated), "{restated}");
        assert!(!has(original), "{original}");
    }
}

/// A condition the caller must meet stands right before the declaration it is
/// about, which itself stays as it was, in the shipped header too.
#[test]
fn a_caller_note_stands_before_its_declaration() {
    for (name, note) in CALLER_NOTES {
        let declaration = format!("XMLSEC_EXPORT int {name} (void);\n");
        let adapted = adapted(declaration.as_bytes()).expect("UTF-8");
        let noted = format!("{note}\n{declaration}");
        assert_eq!(String::from_utf8(adapted).expect("UTF-8"), noted);

        let shipped = HEADERS
            .iter()
            .map(|header| read(&format!("{TARGET}/{header}")))
            .find_map(|text| {
                text.split_once(note)
                    .and_then(|(_, rest)| rest.trim_start().lines().next().map(str::to_owned))
            });
        let declared = shipped.unwrap_or_else(|| panic!("no header has the note on {name}"));
        assert!(
            declared.starts_with("XMLSEC_EXPORT") && declared.contains(name),
            "{declared}"
        );
    }
}

/// The Windows `TSTR` helpers are declared with the UTF-16 strings the
/// library takes and returns, whatever the consumer's `UNICODE` define, so a
/// narrow string passed by a consumer without it is a type error rather than
/// a read past its end; the other conversions keep their declarations.
#[test]
fn the_tstr_helpers_declare_the_utf16_strings_the_library_takes() {
    let header = concat!(
        "XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertUnicodeToUtf8  (LPCWSTR str);\n",
        "XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertTstrToUtf8     (LPCTSTR str);\n",
        "XMLSEC_EXPORT LPTSTR             xmlSecWin32ConvertUtf8ToTstr     (const xmlChar*  str);\n",
    );
    let adapted = String::from_utf8(adapted(header.as_bytes()).expect("UTF-8")).expect("UTF-8");
    assert_eq!(
        adapted,
        concat!(
            "XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertUnicodeToUtf8  (LPCWSTR str);\n",
            "XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertTstrToUtf8     (LPCWSTR str);\n",
            "XMLSEC_EXPORT LPWSTR             xmlSecWin32ConvertUtf8ToTstr     (const xmlChar*  str);\n",
        )
    );
}

/// A directory holding every header with its own name as content.
fn installed(dir: &std::path::Path) {
    for header in HEADERS {
        std::fs::write(dir.join(header), header).expect("write a header");
    }
}

#[test]
fn copied_headers_match_their_source() {
    let source = tempfile::tempdir().expect("source directory");
    let target = tempfile::tempdir().expect("target directory");
    installed(source.path());
    copy(source.path(), target.path()).expect("copy");
    assert_eq!(
        differences(source.path(), target.path()).expect("compare"),
        Vec::<String>::new()
    );
}

/// An edited, a missing and an extra-byte header are each reported by name,
/// so a hand edit of the vendored tree cannot pass the check.
#[test]
fn edited_or_missing_headers_are_reported() {
    let source = tempfile::tempdir().expect("source directory");
    let target = tempfile::tempdir().expect("target directory");
    installed(source.path());
    copy(source.path(), target.path()).expect("copy");
    std::fs::write(target.path().join("transforms.h"), "edited").expect("edit");
    std::fs::remove_file(target.path().join("list.h")).expect("remove");
    std::fs::write(target.path().join("buffer.h"), "buffer.h\n").expect("append");
    assert_eq!(
        differences(source.path(), target.path()).expect("compare"),
        ["buffer.h", "list.h", "transforms.h"]
    );
}

/// The ledger names every exported string constant once, in a stable order;
/// the count follows the upstream line it is generated from.
#[test]
fn the_ledger_names_the_string_constants() {
    let names = declared_strings(&read(LEDGER), "master").expect("ledger");
    assert!(names.contains(&"xmlSecDSigNs".to_owned()));
    assert!(names.contains(&"xmlSecXPointerNs".to_owned()));
    assert!(names.is_sorted());
    assert!(names.windows(2).all(|pair| pair[0] != pair[1]), "unique");
}

/// Each build's constants are its own: a string master removed is named for
/// the release only, one master added for master only.
#[test]
fn each_build_names_its_own_string_constants() {
    // A ledger of its own: the committed one differs between the builds only
    // while master is ahead of the newest release.
    let ledger = r#"{"items":[
        {"kind":"export-variable","name":"xmlSecShared"},
        {"kind":"export-variable","name":"xmlSecRemoved","only_in":"release"},
        {"kind":"export-variable","name":"xmlSecAdded","only_in":"master"},
        {"kind":"export-function","name":"xmlSecCall"},
        {"kind":"algorithm-uri","name":"xmlSecHrefShared"},
        {"kind":"algorithm-uri","name":"xmlSecHrefRenamed","only_in":"release"},
        {"kind":"algorithm-uri","name":"xmlSecHrefRenamed","only_in":"master"},
        {"kind":"wire-string","name":"xmlSecNodeRenamed","only_in":"master"}]}"#;
    assert_eq!(
        declared_strings(ledger, "release").expect("ledger"),
        ["xmlSecRemoved", "xmlSecShared"]
    );
    assert_eq!(
        declared_strings(ledger, "master").expect("ledger"),
        ["xmlSecAdded", "xmlSecShared"]
    );
    // The identifiers whose values differ are the URIs and wire strings of
    // one build only, each named once.
    assert_eq!(
        divergent_identifiers(ledger).expect("ledger"),
        ["xmlSecHrefRenamed", "xmlSecNodeRenamed"]
    );
}

/// Once a release carries what master changed, leaving those scenarios out
/// would compare less than both builds share.
#[test]
fn a_release_without_divergences_is_compared_as_master() {
    let equal = r#"{"divergences":{}}"#;
    let differing = r#"{"divergences":{"changed":{"only_in":"release"}}}"#;
    assert_eq!(super::compared_as("release", equal), Ok("master"));
    assert_eq!(super::compared_as("release", differing), Ok("release"));
    assert_eq!(super::compared_as("master", differing), Ok("master"));
    assert!(super::compared_as("release", "{}").is_err());
}

/// A release without divergences from master has its headers compared, so a
/// stale one is reported; with divergences only the strings of its library
/// are read, which this installation lacks.
#[test]
fn a_stale_header_is_reported_against_a_release_without_divergences() {
    let prefix = tempfile::tempdir().expect("prefix");
    std::fs::write(
        prefix.path().join(crate::install_xmlsec1::MARKER),
        format!("{}\n1.3.14\n4.1.1\nrelease\n", "a".repeat(40)),
    )
    .expect("marker");
    let headers = super::source(prefix.path());
    std::fs::create_dir_all(&headers).expect("headers");
    std::fs::write(headers.join("version.h"), "/* another version */\n").expect("version.h");
    let message = |ledger| {
        super::check_against(prefix.path(), ledger)
            .expect_err("a difference")
            .message
    };
    let compared = message(r#"{"divergences":{}}"#);
    assert!(
        compared.contains("differs from") && compared.contains("version.h"),
        "{compared}"
    );
    let strings = message(r#"{"divergences":{"changed":{"only_in":"release"}},"items":[]}"#);
    assert!(strings.starts_with("read "), "{strings}");
}

/// An oracle whose library cannot be read replaces no header, so the headers
/// never stand beside a version module and a manifest of another build.
#[test]
fn an_unreadable_oracle_library_leaves_the_headers_unchanged() {
    let prefix = tempfile::tempdir().expect("prefix");
    let headers = super::source(prefix.path());
    std::fs::create_dir_all(&headers).expect("oracle headers");
    let target = tempfile::tempdir().expect("target");
    for header in HEADERS {
        std::fs::write(headers.join(header), "/* oracle */\n").expect("oracle header");
        std::fs::write(target.path().join(header), "/* current */\n").expect("current header");
    }
    let error = super::generate(
        prefix.path(),
        r#"{"divergences":{},"items":[]}"#,
        target.path(),
    )
    .expect_err("the library is missing");
    assert!(error.message.starts_with("read "), "{}", error.message);
    for header in HEADERS {
        let kept = std::fs::read_to_string(target.path().join(header)).expect("header");
        assert_eq!(kept, "/* current */\n", "{header}");
    }
}

/// Against the release, a string both export must carry the same bytes; an
/// identifier the ledger records as divergent, and one master no longer
/// exports, are left out.
#[test]
fn a_release_string_with_other_bytes_is_reported() {
    let table = render(&[
        ("xmlSecSame".to_owned(), b"a\0".to_vec()),
        ("xmlSecChanged".to_owned(), b"new\0".to_vec()),
        ("xmlSecDivergent".to_owned(), b"final\0".to_vec()),
    ]);
    let release = [
        ("xmlSecSame".to_owned(), b"a\0".to_vec()),
        ("xmlSecChanged".to_owned(), b"old\0".to_vec()),
        ("xmlSecDivergent".to_owned(), b"experimental\0".to_vec()),
        ("xmlSecRemoved".to_owned(), b"gone\0".to_vec()),
        ("xmlSecDeleted".to_owned(), b"shared\0".to_vec()),
    ];
    // Master exports every name but the one it removed; a shared string the
    // table lost is reported, not left out with master's removals.
    let master = [
        "xmlSecSame",
        "xmlSecChanged",
        "xmlSecDivergent",
        "xmlSecDeleted",
    ]
    .map(str::to_owned);
    assert_eq!(
        changed_strings(&table, &release, &master, &["xmlSecDivergent".to_owned()]),
        ["xmlSecChanged", "xmlSecDeleted"]
    );
}

/// The build is the one the installer recorded; an installation of a bare
/// commit, or an earlier marker without a build, is refused.
#[test]
fn the_oracle_build_comes_from_its_marker() {
    let prefix = tempfile::tempdir().expect("prefix");
    let marker = prefix.path().join(crate::install_xmlsec1::MARKER);
    let commit = "a".repeat(40);
    for (text, expected) in [
        (
            format!("{commit}\n1.3.14\n4.1.1\nrelease\n"),
            Some("release"),
        ),
        (format!("{commit}\n1.3.14\n4.1.1\nmaster\n"), Some("master")),
        (format!("{commit}\n1.3.14\n4.1.1\ncommit\n"), None),
        (format!("{commit}\n1.3.14\n4.1.1\n"), None),
    ] {
        std::fs::write(&marker, &text).expect("marker");
        assert_eq!(
            installed_build(prefix.path()).ok().as_deref(),
            expected,
            "{text:?}"
        );
    }
}

/// The table exports each constant with its exact bytes and NUL, escapes
/// what a byte string cannot hold literally, and wraps lines as rustfmt does.
#[test]
fn the_string_table_keeps_every_byte() {
    let long = format!("{}\0", "x".repeat(80)).into_bytes();
    let table = render(&[
        ("xmlSecA".to_owned(), b"a\"b\\c\x01\0".to_vec()),
        ("xmlSecLong".to_owned(), long),
    ]);
    assert!(table.contains("pub(crate) static xmlSecA: [u8; 7] = *b\"a\\\"b\\\\c\\x01\\0\";"));
    assert!(table.contains("pub(crate) static xmlSecLong: [u8; 81] =\n    *b\"xxx"));
    assert_eq!(table.matches("#[unsafe(no_mangle)]").count(), 2);
}

/// A source without a header fails the check rather than passing two absent
/// files as equal.
#[test]
fn a_header_missing_from_the_source_is_reported() {
    let source = tempfile::tempdir().expect("source directory");
    let target = tempfile::tempdir().expect("target directory");
    installed(source.path());
    copy(source.path(), target.path()).expect("copy");
    std::fs::remove_file(source.path().join("xmlsec.h")).expect("remove");
    std::fs::remove_file(target.path().join("xmlsec.h")).expect("remove");
    assert_eq!(
        differences(source.path(), target.path()).expect("compare"),
        ["xmlsec.h"]
    );
}
