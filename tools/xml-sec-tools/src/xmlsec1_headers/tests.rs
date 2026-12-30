use super::{
    CALLER_NOTES, DOC_EDITS, HEADERS, Headers, LEDGER, PLATFORMS_HEADER, TARGET, adapted, complete,
    declared_strings, differences, installed_build, render, write,
};
use crate::test_support::read;
use serde_json::{Value, json};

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
    assert_eq!(
        adapted(header),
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
    assert_eq!(
        adapted(header),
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
    assert_eq!(
        adapted(header),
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
    assert_eq!(
        adapted(header),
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
        assert_eq!(adapted(&declaration), format!("{note}\n{declaration}"));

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
    assert_eq!(
        adapted(header),
        concat!(
            "XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertUnicodeToUtf8  (LPCWSTR str);\n",
            "XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertTstrToUtf8     (LPCWSTR str);\n",
            "XMLSEC_EXPORT LPWSTR             xmlSecWin32ConvertUtf8ToTstr     (const xmlChar*  str);\n",
        )
    );
}

/// Every header with its own name as content.
fn named_headers() -> Headers {
    HEADERS
        .iter()
        .map(|header| ((*header).to_owned(), (*header).to_owned()))
        .collect()
}

#[test]
fn written_headers_match_what_was_generated() {
    let target = tempfile::tempdir().expect("target directory");
    let headers = named_headers();
    write(&headers, target.path()).expect("write");
    assert_eq!(
        differences(&headers, target.path()).expect("compare"),
        Vec::<String>::new()
    );
}

/// An edited, a missing and an extra-byte header are each reported by name,
/// so a hand edit of the generated tree cannot pass the check.
#[test]
fn edited_or_missing_headers_are_reported() {
    let target = tempfile::tempdir().expect("target directory");
    let headers = named_headers();
    write(&headers, target.path()).expect("write");
    std::fs::write(target.path().join("transforms.h"), "edited").expect("edit");
    std::fs::remove_file(target.path().join("list.h")).expect("remove");
    std::fs::write(target.path().join("buffer.h"), "buffer.h\n").expect("append");
    assert_eq!(
        differences(&headers, target.path()).expect("compare"),
        ["buffer.h", "list.h", "transforms.h"]
    );
}

/// The ledger names every string constant the release exports once, in a
/// stable order; one that master alone exports is none of the library's.
#[test]
fn the_ledger_names_the_string_constants_of_the_release() {
    let committed: Value = serde_json::from_str(&read(LEDGER)).expect("ledger");
    let names = declared_strings(&committed).expect("names");
    assert!(names.contains(&"xmlSecDSigNs".to_owned()));
    assert!(names.contains(&"xmlSecXPointerNs".to_owned()));
    assert!(names.is_sorted());
    assert!(names.windows(2).all(|pair| pair[0] != pair[1]), "unique");

    let ledger = json!({"items": [
        {"kind": "export-variable", "name": "xmlSecShared"},
        {"kind": "export-variable", "name": "xmlSecRemoved", "only_in": "release"},
        {"kind": "export-variable", "name": "xmlSecAdded", "only_in": "master"},
        {"kind": "export-function", "name": "xmlSecCall"},
    ]});
    assert_eq!(
        declared_strings(&ledger).expect("names"),
        ["xmlSecRemoved", "xmlSecShared"]
    );
}

/// An oracle prefix whose marker names `build`.
fn oracle(build: &str) -> tempfile::TempDir {
    let prefix = tempfile::tempdir().expect("prefix");
    std::fs::write(
        prefix.path().join(crate::install_xmlsec1::MARKER),
        format!("{}\n1.3.14\n4.1.1\n{build}\n", "a".repeat(40)),
    )
    .expect("marker");
    prefix
}

/// Master's public headers have no structures, so generating from them would
/// drop the release's API: neither the check nor the generation takes them.
#[test]
fn the_headers_are_not_generated_from_master() {
    let prefix = oracle("master");
    let target = tempfile::tempdir().expect("target");
    let ledger = json!({"divergences": {}, "items": []});
    for refused in [
        super::check_against(prefix.path(), &ledger, target.path()),
        super::generate(prefix.path(), &ledger, target.path()),
    ] {
        let message = refused.expect_err("a master oracle").message;
        assert!(
            message.contains("not the newest libxmlsec1 release"),
            "{message}"
        );
    }
}

/// An oracle whose library cannot be read replaces no header, so the headers
/// never stand beside a version module and a manifest of another build.
#[test]
fn an_unreadable_oracle_library_leaves_the_headers_unchanged() {
    let prefix = oracle("release");
    let headers = super::source(prefix.path());
    std::fs::create_dir_all(&headers).expect("oracle headers");
    let target = tempfile::tempdir().expect("target");
    for header in HEADERS {
        std::fs::write(headers.join(header), "/* oracle */\n").expect("oracle header");
        std::fs::write(target.path().join(header), "/* current */\n").expect("current header");
    }
    let error = super::generate(
        prefix.path(),
        &json!({"divergences": {}, "items": []}),
        target.path(),
    )
    .expect_err("the library is missing");
    assert!(error.message.starts_with("read "), "{}", error.message);
    for header in HEADERS {
        let kept = std::fs::read_to_string(target.path().join(header)).expect("header");
        assert_eq!(kept, "/* current */\n", "{header}");
    }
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

/// An oracle without one of the headers fails the generation, naming it,
/// rather than shipping a tree that lacks it.
#[test]
fn a_header_missing_from_the_oracle_is_reported() {
    let source = tempfile::tempdir().expect("source directory");
    write(&named_headers(), source.path()).expect("write");
    std::fs::remove_file(source.path().join("xmlsec.h")).expect("remove");
    let message = super::shipped(source.path(), &json!({"divergences": {}, "items": []}))
        .expect_err("a missing header")
        .message;
    assert!(message.contains("xmlsec.h"), "{message}");
}

/// The end of a release header, before which master's additions go.
const HEADER_END: &str = "#ifdef __cplusplus\n}\n#endif /* __cplusplus */\n";
/// The comment over the additions of a header.
const ADDITIONS_NOTE: &str = "/* Declared in this header since libxmlsec1 1.4; the 1.3 declarations above\n * and in the other headers stay as they are. */\n";

fn release_headers(texts: &[(&str, &str)]) -> Headers {
    texts
        .iter()
        .map(|(name, body)| ((*name).to_owned(), format!("{body}{HEADER_END}")))
        .collect()
}

/// A ledger of `items` whose divergence `new` the library follows and whose
/// divergence `other` it does not.
fn ledger(items: &[Value]) -> Value {
    json!({
        "divergences": {"new": {"followed": true}, "other": {}},
        "items": items,
    })
}

fn function(name: &str, conditions: &[&str]) -> Value {
    json!({
        "kind": "export-function",
        "name": name,
        "detail": format!("XMLSEC_EXPORT int {name}(void);"),
        "source": "include/xmlsec/keys.h",
        "conditions": conditions,
        "only_in": "master",
        "divergence": "new",
    })
}

/// A function the library follows is declared in master's header, and one it
/// does not follow, one of a private header and one both builds have are not.
#[test]
fn only_followed_public_functions_of_master_are_added() {
    let mut other = function("xmlSecOther", &[]);
    other["divergence"] = json!("other");
    let mut private = function("xmlSecPrivate", &[]);
    private["source"] = json!("include/xmlsec/private/keys.h");
    let mut shared = function("xmlSecShared", &[]);
    shared["only_in"] = Value::Null;
    let mut texts = release_headers(&[("keys.h", "/* 1.3 */\n")]);
    complete(
        &mut texts,
        &ledger(&[
            function("xmlSecNew", &["#ifndef XMLSEC_KEYS_H"]),
            other,
            private,
            shared,
        ]),
    )
    .expect("complete");
    assert_eq!(
        texts["keys.h"],
        format!("/* 1.3 */\n{ADDITIONS_NOTE}XMLSEC_EXPORT int xmlSecNew(void);\n\n{HEADER_END}")
    );
}

/// Declarations of one branch share its `#if`, a nested branch stands inside
/// its outer one, and an `#else` goes on with its `#if`, which closes once.
#[test]
fn additions_of_one_branch_share_its_condition() {
    let mut texts = release_headers(&[("keys.h", "")]);
    complete(
        &mut texts,
        &ledger(&[
            function("xmlSecElse", &["#ifdef A", "#else"]),
            function("xmlSecNested", &["#ifdef A", "#ifndef B"]),
            function("xmlSecPlain", &[]),
            function("xmlSecInA", &["#ifdef A"]),
        ]),
    )
    .expect("complete");
    assert_eq!(
        texts["keys.h"],
        format!(
            "{ADDITIONS_NOTE}{}\n{HEADER_END}",
            concat!(
                "XMLSEC_EXPORT int xmlSecPlain(void);\n",
                "#ifdef A\n",
                "XMLSEC_EXPORT int xmlSecInA(void);\n",
                "#ifndef B\n",
                "XMLSEC_EXPORT int xmlSecNested(void);\n",
                "#endif /* ifndef B */\n",
                "#else\n",
                "XMLSEC_EXPORT int xmlSecElse(void);\n",
                "#endif /* ifdef A */\n",
            )
        )
    );
}

/// Master's platform header offers the release's macros by including their
/// header, not by a second definition, and adds the one the release lacks: a
/// fallback that repeats the outer test comes after the attempts it backs up,
/// since before them it would define the macro empty.
#[test]
fn the_platform_header_adds_what_the_release_lacks() {
    let defines = |name: &str, header: &str, build: &str, detail: &str, conditions: &[&str]| {
        json!({
            "kind": "macro",
            "name": name,
            "detail": detail,
            "source": format!("include/xmlsec/{header}"),
            "conditions": conditions,
            "only_in": build,
            "divergence": "new",
        })
    };
    let undefined = "#if !defined(XMLSEC_FORMAT)";
    let mut texts = Headers::from([(PLATFORMS_HEADER.0.to_owned(), PLATFORMS_HEADER.1.to_owned())]);
    complete(
        &mut texts,
        &ledger(&[
            defines("XMLSEC_EXPORT", "exports.h", "release", "", &[]),
            defines("XMLSEC_EXPORT", "platforms.h", "master", "", &[]),
            defines(
                "XMLSEC_PLATFORMS_H",
                "platforms.h",
                "master",
                "#define XMLSEC_PLATFORMS_H",
                &["#ifndef XMLSEC_PLATFORMS_H"],
            ),
            defines(
                "XMLSEC_FORMAT",
                "platforms.h",
                "master",
                "#define XMLSEC_FORMAT",
                &[
                    "#ifndef XMLSEC_PLATFORMS_H",
                    undefined,
                    "# if !defined(XMLSEC_FORMAT)",
                ],
            ),
            defines(
                "XMLSEC_FORMAT",
                "platforms.h",
                "master",
                "# define XMLSEC_FORMAT 1",
                &["#ifndef XMLSEC_PLATFORMS_H", undefined, "# if defined(A)"],
            ),
        ]),
    )
    .expect("complete");
    let text = &texts["platforms.h"];
    assert!(text.contains("#include <xmlsec/exports.h>\n"));
    assert!(!text.contains("XMLSEC_EXPORT"), "{text}");
    assert_eq!(text.matches("#define XMLSEC_PLATFORMS_H\n").count(), 1);
    assert!(
        text.contains(concat!(
            "#if !defined(XMLSEC_FORMAT)\n",
            "#if defined(A)\n",
            "# define XMLSEC_FORMAT 1\n",
            "#endif /* if defined(A) */\n",
            "#if !defined(XMLSEC_FORMAT)\n",
            "#define XMLSEC_FORMAT\n",
            "#endif /* if !defined(XMLSEC_FORMAT) */\n",
            "#endif /* if !defined(XMLSEC_FORMAT) */\n",
        )),
        "{text}"
    );
}

/// A name the release has as a function-like macro is declared in
/// parentheses, so the declaration is not expanded as a use of the macro,
/// which stays.
#[test]
fn a_function_beside_a_macro_of_its_name_is_declared_in_parentheses() {
    let release = "#define xmlSecNew(a) (a)\n";
    let mut texts = release_headers(&[("keys.h", ""), ("xmltree.h", release)]);
    complete(&mut texts, &ledger(&[function("xmlSecNew", &[])])).expect("complete");
    assert!(texts["keys.h"].contains("XMLSEC_EXPORT int (xmlSecNew)(void);\n"));
    assert!(texts["xmltree.h"].starts_with(release));
}

fn type_item(kind: &str, name: &str, source: &str, build: &str) -> Value {
    json!({
        "kind": kind,
        "name": name,
        "detail": "",
        "source": source,
        "conditions": [],
        "only_in": build,
    })
}

/// A type master declares in another header moves there with its comment, so
/// that no source sees it twice, and stands before the functions that take
/// it; the declarations around it stay.
#[test]
fn a_type_master_moved_stands_in_its_new_header_only() {
    let kept = "typedef enum {\n    xmlSecKept\n} xmlSecKeptMode;\n";
    let moved = "/**\n * @brief The mode.\n */\ntypedef enum {\n    xmlSecModeA,\n    xmlSecModeB\n} xmlSecMode;";
    let mut texts = release_headers(&[
        ("buffer.h", &format!("{kept}\n{moved}\n\nint after;\n")),
        ("keys.h", ""),
    ]);
    complete(
        &mut texts,
        &ledger(&[
            function("xmlSecNew", &[]),
            type_item("enum", "xmlSecMode", "include/xmlsec/buffer.h", "release"),
            type_item("enum", "xmlSecMode", "include/xmlsec/keys.h", "master"),
        ]),
    )
    .expect("complete");
    assert_eq!(
        texts["buffer.h"],
        format!("{kept}\nint after;\n{HEADER_END}")
    );
    assert_eq!(
        texts["keys.h"],
        format!("{ADDITIONS_NOTE}{moved}\nXMLSEC_EXPORT int xmlSecNew(void);\n\n{HEADER_END}")
    );
}

/// A type the release has nowhere cannot be taken from it; it is reported,
/// not left out unnoticed.
#[test]
fn a_type_only_master_has_is_reported() {
    let mut texts = release_headers(&[("keys.h", "")]);
    let error = complete(
        &mut texts,
        &ledger(&[type_item(
            "typedef",
            "xmlSecFresh",
            "include/xmlsec/keys.h",
            "master",
        )]),
    )
    .expect_err("a new type");
    assert_eq!(error, "xmlSecFresh is a type of master the release lacks");
}

/// The headers carry master's version, whose behavior the library follows;
/// the layout of the line stays, and a longer name is another macro.
#[test]
fn the_version_macros_take_masters_values() {
    let mut texts = release_headers(&[(
        "version.h",
        "#define XMLSEC_VERSION_MINOR_X          7\n#define XMLSEC_VERSION_MINOR            3\n",
    )]);
    let version = json!({
        "kind": "macro",
        "name": "XMLSEC_VERSION_MINOR",
        "detail": "#define XMLSEC_VERSION_MINOR 4",
        "source": "include/xmlsec/version.h.in",
        "only_in": "master",
    });
    complete(&mut texts, &ledger(&[version])).expect("complete");
    assert_eq!(
        texts["version.h"],
        format!(
            "#define XMLSEC_VERSION_MINOR_X          7\n#define XMLSEC_VERSION_MINOR            4\n{HEADER_END}"
        )
    );
}
