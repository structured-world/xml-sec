use super::{
    FIPS_ONLY, HEADER, Library, Mode, Target, build_step, declared, declared_with,
    first_difference, host, layout_program, library, oracle_program_step, symbol_mismatch, targets,
    test_step,
};
use crate::test_support::read;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|&name| name.to_owned()).collect()
}

/// An oracle program loads the libraries of its own installation first and
/// its crypto library from there, whatever loader path the job exports for
/// another installation.
#[test]
fn an_oracle_program_loads_its_own_installation() {
    let library = Library {
        shared: PathBuf::from("/t/debug/libxml_sec_xmlsec1.so"),
        import: None,
        archive: None,
    };
    let step = oracle_program_step(
        &PathBuf::from("/s/app-oracle"),
        &[PathBuf::from("sign1-res.xml")],
        &PathBuf::from("/o/master"),
        &library,
    );
    assert_eq!(step.args, ["sign1-res.xml"]);
    let value = |name: &str| {
        let (_, value) = step
            .env
            .iter()
            .find(|(key, _)| key == name)
            .unwrap_or_else(|| panic!("{name} is set"));
        value.clone()
    };
    assert_eq!(
        PathBuf::from(value("LTDL_LIBRARY_PATH")),
        PathBuf::from("/o/master/lib")
    );
    for variable in ["LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"] {
        let path = value(variable);
        assert_eq!(
            std::env::split_paths(&path).next(),
            Some(PathBuf::from("/o/master/lib")),
            "{variable}={path}"
        );
    }
}

#[test]
fn the_host_comes_from_the_compiler_report() {
    // The programs are built for the triple the library was built for.
    let report = "rustc 1.99.0\nbinary: rustc\nhost: x86_64-unknown-linux-gnu\nrelease: 1.99.0\n";
    assert_eq!(host(report).unwrap(), "x86_64-unknown-linux-gnu");
    assert!(host("rustc 1.99.0\n").is_err());
}

#[test]
fn the_library_is_the_one_cargo_names_for_the_crate() {
    // Diagnostics, other crates and the build-finished line are skipped; a
    // fresh artifact is reported like a rebuilt one.
    let messages = [
        r#"{"reason":"compiler-artifact","target":{"name":"xml_sec"},"filenames":["/t/libxml_sec.rlib"]}"#,
        "not json",
        r#"{"reason":"compiler-artifact","target":{"name":"xml_sec_capi"},"fresh":true,"filenames":["/t/debug/libxml_sec_capi.rlib","/t/debug/libxml_sec_capi.so","/t/debug/libxml_sec_capi.a"]}"#,
        r#"{"reason":"build-finished","success":true}"#,
    ]
    .join("\n");
    let found = library(&messages, Target::Clean, ".so").unwrap();
    assert_eq!(
        found,
        Library {
            shared: PathBuf::from("/t/debug/libxml_sec_capi.so"),
            import: None,
            archive: Some(PathBuf::from("/t/debug/libxml_sec_capi.a")),
        }
    );
    assert_eq!(found.directory(), PathBuf::from("/t/debug"));
    // Each Windows toolchain names its import library with the extension of
    // its static library; neither import library is taken for the archive.
    let windows = r#"{"reason":"compiler-artifact","target":{"name":"xml_sec_capi"},"filenames":["C:/t/xml_sec_capi.dll","C:/t/xml_sec_capi.dll.lib","C:/t/xml_sec_capi.lib"]}"#;
    let msvc = library(windows, Target::Clean, ".dll").unwrap();
    assert_eq!(
        msvc.import,
        Some(PathBuf::from("C:/t/xml_sec_capi.dll.lib"))
    );
    assert_eq!(msvc.archive, Some(PathBuf::from("C:/t/xml_sec_capi.lib")));
    let mingw = r#"{"reason":"compiler-artifact","target":{"name":"xml_sec_capi"},"filenames":["C:/t/xml_sec_capi.dll","C:/t/libxml_sec_capi.dll.a","C:/t/libxml_sec_capi.a"]}"#;
    assert_eq!(
        library(mingw, Target::Clean, ".dll").unwrap().archive,
        Some(PathBuf::from("C:/t/libxml_sec_capi.a"))
    );
    assert!(library(&messages, Target::Clean, ".dylib").is_err());
    assert!(
        library(
            r#"{"reason":"build-finished","success":true}"#,
            Target::Clean,
            ".so"
        )
        .is_err()
    );
    // The bridge's build also reports the clean library it depends on; only
    // its own artifact is the bridge.
    let bridge = [
        messages.as_str(),
        r#"{"reason":"compiler-artifact","target":{"name":"xml_sec_libxml2"},"filenames":["/t/debug/libxml_sec_libxml2.rlib","/t/debug/libxml_sec_libxml2.so"]}"#,
    ]
    .join("\n");
    assert_eq!(
        library(&bridge, Target::Libxml2, ".so").unwrap().shared,
        PathBuf::from("/t/debug/libxml_sec_libxml2.so")
    );
    assert!(library(&messages, Target::Libxml2, ".so").is_err());
}

#[test]
fn the_tree_library_declares_the_clean_api_its_entry_point_and_the_tree() {
    // The tree library reexports the clean C API, so its exports are checked
    // against the clean header, its own and the tree functions' header, and
    // its programs include their directories.
    let headers = Target::Libxml2.headers();
    assert_eq!(headers[0], HEADER);
    let entry = declared(&read(headers[1]));
    assert!(entry.contains("xs_tree_document"));
    assert!(!declared(&read(HEADER)).contains("xs_tree_document"));
    let tree = declared(&read(headers[2]));
    assert!(tree.contains("xsReadMemory") && tree.contains("xsFree"));
    assert_eq!(Target::Libxml2.includes().len(), 2);
    // Nothing is resolved at run time, so it is qualified on every platform.
    assert!(targets().contains(&Target::Libxml2));
}

#[test]
fn declarations_are_functions_before_their_parameter_lists() {
    // Return and parameter types share the prefix but are not functions, and
    // comments and macros declare nothing.
    let header = "/* see xs_abi_version() */\n\
                  #define XS_X(a) a\n\
                  xs_status xs_one(XsBytes a, xs_status *b);\n\
                  uint32_t xs_two(void); xs_status xs_three(\n\
                  \x20   XsError error);\n";
    assert_eq!(declared(header), names(&["xs_one", "xs_three", "xs_two"]));
    let real = declared(&read(HEADER));
    for name in [
        "xs_abi_version",
        "xs_sign",
        "xs_buffer_free",
        "xs_error_destroy",
        FIPS_ONLY,
    ] {
        assert!(real.contains(name), "{name}");
    }
    assert!(!real.contains("xs_status"));
}

/// A libxmlsec1 declaration whose parameter list starts on the line after
/// the name still declares that name.
#[test]
fn a_parameter_list_on_the_next_line_declares_the_name() {
    // A name in parentheses, which a macro of the same name leaves alone,
    // declares it too; a parameter's type or a callback does not.
    let header = "XMLSEC_EXPORT void              xmlSecOneEnableOutput\n\
                  \x20                                                (int enabled);\n\
                  XMLSEC_EXPORT int xmlSecTwo (void);\n\
                  XMLSEC_EXPORT const char* (xmlSecThree)(const xmlNodePtr node);\n\
                  XMLSEC_EXPORT int xmlSecFour(xmlSecFive);\n";
    assert_eq!(
        declared_with(header, "xmlSec"),
        names(&[
            "xmlSecFour",
            "xmlSecOneEnableOutput",
            "xmlSecThree",
            "xmlSecTwo"
        ])
    );
}

#[test]
fn exports_and_declarations_must_match_except_the_optional_engine() {
    // An undeclared export is ABI nobody can call correctly; a declared
    // function the library lacks fails only at a caller's link time.
    let declared = names(&["xs_a", "xs_b", FIPS_ONLY]);
    assert_eq!(symbol_mismatch(&declared, &names(&["xs_a", "xs_b"])), None);
    assert_eq!(
        symbol_mismatch(&declared, &names(&["xs_a", "xs_b", FIPS_ONLY])),
        None
    );
    assert!(symbol_mismatch(&declared, &names(&["xs_a"])).is_some_and(|m| m.contains("xs_b")));
    assert!(
        symbol_mismatch(&declared, &names(&["xs_a", "xs_b", "xs_c"]))
            .is_some_and(|m| m.contains("xs_c"))
    );
    // Exports are read under every name, so an export outside the surface's
    // prefix, a Rust item for one, is undeclared too.
    assert!(
        symbol_mismatch(&declared, &names(&["xs_a", "xs_b", "rust_begin_unwind"]))
            .is_some_and(|m| m.contains("rust_begin_unwind"))
    );
}

#[test]
fn libxmlsec1_declarations_are_found_across_alignment_spaces() {
    // libxmlsec1 aligns names and parameter lists with spaces; function
    // pointer typedefs and macros are not exported functions.
    let header = "XMLSEC_EXPORT xmlSecBufferPtr   xmlSecBufferCreate              (xmlSecSize size);\n\
                  typedef int (*xmlSecTransformInitializeMethod) (xmlSecTransformPtr t);\n\
                  #define xmlSecTransformIsValid(t) ((t) != NULL)\n\
                  XMLSEC_EXPORT int xmlSecInit(void);\n";
    assert_eq!(
        declared_with(header, "xmlSec"),
        names(&["xmlSecBufferCreate", "xmlSecInit"])
    );
    let real = declared_with(
        &read("crates/xml-sec-xmlsec1/include/xmlsec/transforms.h"),
        "xmlSec",
    );
    for name in [
        "xmlSecTransformCtxCreate",
        "xmlSecTransformPushBin",
        "xmlSecTransformIdsGet",
    ] {
        assert!(real.contains(name), "{name}");
    }
}

#[test]
fn exported_variables_are_declarations_too() {
    // The string constants are data exports; a function prototype is not a
    // variable.
    let header = "XMLSEC_EXPORT_VAR const xmlChar xmlSecNs[];\n\
                  XMLSEC_EXPORT_VAR int xmlSecFlag;\n\
                  XMLSEC_EXPORT int xmlSecInit(void);\n";
    assert_eq!(
        super::declared_variables(header, "xmlSec"),
        names(&["xmlSecFlag", "xmlSecNs"])
    );
    let real = super::declared_variables(
        &read("crates/xml-sec-xmlsec1/include/xmlsec/strings.h"),
        "xmlSec",
    );
    assert!(real.contains("xmlSecDSigNs"));
    assert!(real.contains("xmlSecNameBase64"));
}

#[test]
fn the_layout_program_prints_every_baseline_record() {
    // One line per structure, field and enumerator of the baseline, so both
    // builds print comparable records and a field the headers lack fails to
    // compile rather than being skipped.
    let baseline = r#"{"structs":[{"name":"_S","fields":[{"name":"a"},{"name":"b"}]}],
        "enums":[{"name":"E","values":[{"name":"eOne"}]}]}"#;
    let program = layout_program(baseline).unwrap();
    assert!(program.starts_with("#define XMLSEC_PRIVATE 1\n"));
    // A deprecated member is measured like any other: the program builds
    // with `-Werror`, so the warning on its use is switched off.
    assert!(program.contains("\n#define XMLSEC_DEPRECATED_MEMBER\n"));
    assert!(program.contains("sizeof(struct _S), (unsigned long)alignof(struct _S)"));
    assert!(program.contains("offsetof(struct _S, a)"));
    assert!(program.contains("offsetof(struct _S, b)"));
    assert!(program.contains("(int)eOne"));
    assert!(layout_program("{}").is_err());
    let real = layout_program(&read("compatibility/libxmlsec1-abi-linux-x86_64.json")).unwrap();
    assert!(real.contains("offsetof(struct _xmlSecTransformCtx, enabledTransforms)"));
}

#[test]
fn the_lines_only_the_other_build_prints_are_left_out() {
    // A program built against the library prints master's behavior; a
    // release oracle skips those scenarios, so their tagged lines leave the
    // comparison. Against master they are compared.
    let output = "same\nmaster: grown 3008\nalso same\n";
    assert_eq!(
        super::shared_output(output, "release").unwrap(),
        "same\nalso same\n"
    );
    assert_eq!(super::shared_output(output, "master").unwrap(), output);
    // Only a line starting with the tag is master's.
    assert_eq!(
        super::shared_output("not master: x\n", "release").unwrap(),
        "not master: x\n"
    );
    // A block holds every line a scenario prints, reports included.
    let block = "a\nmaster: {\n  report: changed\n  verify: 0\nmaster: }\nb\n";
    assert_eq!(super::shared_output(block, "release").unwrap(), "a\nb\n");
    assert_eq!(super::shared_output(block, "master").unwrap(), block);
    // An unbalanced block is a broken program, not output to compare.
    assert!(super::shared_output("master: }\n", "release").is_err());
    assert!(super::shared_output("master: {\nx\n", "release").is_err());
    // An API of the release's that master removed: the other way round.
    let removed = "a\nrelease: {\n  use with\nrelease: }\nrelease: max=9\nb\n";
    assert_eq!(super::shared_output(removed, "master").unwrap(), "a\nb\n");
    assert_eq!(super::shared_output(removed, "release").unwrap(), removed);
}

#[test]
fn a_header_master_removed_stands_for_its_private_ones() {
    // The programs include the release's headers on both sides; a master
    // oracle gets only those it no longer installs, so its own are not hidden.
    let prefix = tempfile::tempdir().unwrap();
    let installed = crate::xmlsec1_headers::source(prefix.path());
    std::fs::create_dir_all(&installed).unwrap();
    std::fs::write(installed.join("keys.h"), "/* master */\n").unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let removed = super::removed_headers(prefix.path(), scratch.path()).unwrap();
    assert!(!removed.join("xmlsec/keys.h").exists());
    assert_eq!(
        std::fs::read_to_string(removed.join("xmlsec/list.h")).unwrap(),
        "#include \"tree.h\"\n"
    );
}

#[test]
fn the_layout_program_measures_the_structures_of_the_release() {
    // The library has the release's structures and enumerations: a form only
    // master gave a record is not the library's and would not compile.
    let baseline = r#"{"structs":[
        {"name":"_Shared","fields":[{"name":"a"}]},
        {"name":"_Changed","fields":[{"name":"old"}],"only_in":"release"},
        {"name":"_Changed","fields":[{"name":"new"}],"only_in":"master"}],
        "enums":[{"name":"E","values":[{"name":"eKept"}],"only_in":"release"},
        {"name":"E","values":[{"name":"eAdded"}],"only_in":"master"}]}"#;
    let program = layout_program(baseline).unwrap();
    assert!(program.contains("offsetof(struct _Shared, a)"));
    assert!(program.contains("offsetof(struct _Changed, old)"));
    assert!(!program.contains("offsetof(struct _Changed, new)"));
    assert!(program.contains("(int)eKept"));
    assert!(!program.contains("eAdded"));
}

#[test]
fn differences_name_the_first_differing_line() {
    // A missing or extra line is a difference, as is a changed one.
    assert_eq!(first_difference("a\nb\n", "a\nb\n"), None);
    assert!(first_difference("a\nb\n", "a\nc\n").is_some_and(|d| d.starts_with("line 2")));
    assert!(first_difference("a\n", "a\nb\n").is_some_and(|d| d.contains("None")));
    assert!(first_difference("a\nb\n", "a\n").is_some_and(|d| d.starts_with("line 2")));
}

#[test]
fn the_sanitized_build_keeps_the_callers_flags_and_names_its_target() {
    // The sanitizer applies to the target only, never to build scripts, and
    // adds to the caller's flags rather than replacing them.
    let plain = build_step(
        Target::Clean,
        Mode::Plain,
        "x86_64-unknown-linux-gnu",
        Some("-Dwarnings"),
    );
    assert_eq!(plain.program, "cargo");
    assert_eq!(
        plain.args,
        [
            "build",
            "-p",
            "xml-sec-capi",
            "--lib",
            "--message-format=json-render-diagnostics"
        ]
    );
    assert_eq!(plain.env.len(), 0);
    let sanitized = build_step(
        Target::Clean,
        Mode::Sanitized,
        "x86_64-unknown-linux-gnu",
        Some("-Dwarnings"),
    );
    assert_eq!(sanitized.args[0], "+nightly");
    assert!(
        sanitized
            .args
            .ends_with(&["--target".to_owned(), "x86_64-unknown-linux-gnu".to_owned()])
    );
    assert_eq!(
        sanitized.env,
        [(
            "RUSTFLAGS".to_owned(),
            "-Dwarnings -Zsanitizer=address".to_owned()
        )]
    );
    let tests = test_step("aarch64-apple-darwin", None);
    let mut expected = vec!["+nightly", "nextest", "run"];
    for target in targets() {
        expected.extend(["-p", target.package()]);
    }
    // The libxmlsec1-compatible library's tests run wherever the bridge's do.
    if targets().contains(&Target::Libxml2) {
        expected.extend(["-p", Target::Xmlsec1.package()]);
    }
    expected.extend(["--target", "aarch64-apple-darwin"]);
    assert_eq!(tests.args, expected);
    assert_eq!(
        tests.env,
        [("RUSTFLAGS".to_owned(), "-Zsanitizer=address".to_owned())]
    );
}
