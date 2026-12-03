use super::{
    Export, abi_layout_program, line_difference, native_libraries, probe_program, snapshot_path,
    static_build_step, tuple_name, undeclared,
};
use crate::capi::{abi_options, is_archive};
use crate::test_support::read;
use std::collections::BTreeSet;
use std::path::Path;

fn export(name: &str, function: bool) -> Export {
    Export {
        name: name.to_owned(),
        function,
        size: None,
    }
}

#[test]
fn a_tuple_names_the_platform_and_its_compiler_abi() {
    // GCC and Clang share the Linux ABI, MSVC and MinGW are two Windows ABIs,
    // and macOS has one; the architecture always takes part.
    assert_eq!(
        tuple_name("x86_64-unknown-linux-gnu").unwrap(),
        "linux-x86_64-gnu"
    );
    assert_eq!(
        tuple_name("i686-unknown-linux-gnu").unwrap(),
        "linux-i686-gnu"
    );
    assert_eq!(tuple_name("aarch64-apple-darwin").unwrap(), "macos-aarch64");
    assert_eq!(
        tuple_name("x86_64-pc-windows-msvc").unwrap(),
        "windows-x86_64-msvc"
    );
    assert_eq!(
        tuple_name("x86_64-pc-windows-gnu").unwrap(),
        "windows-x86_64-gnu"
    );
    for unsupported in ["wasm32-unknown-unknown", "thumbv7em-none-eabihf", ""] {
        assert!(tuple_name(unsupported).is_err(), "{unsupported}");
    }
    assert_eq!(
        snapshot_path("linux-x86_64-gnu"),
        "compatibility/xml-sec-xmlsec1-abi-linux-x86_64-gnu.json"
    );
}

#[test]
fn an_export_of_any_name_must_be_declared() {
    // A Rust or helper symbol is caught whatever its prefix, as is an
    // undeclared libxmlsec1 name.
    let declared: BTreeSet<String> = ["xmlSecInit", "xsReadMemory"].map(str::to_owned).into();
    let exports = [
        export("rust_eh_personality", true),
        export("xmlSecInit", true),
        export("xmlSecHidden", false),
        export("xsReadMemory", true),
    ];
    assert_eq!(
        undeclared(&exports, &declared),
        ["rust_eh_personality", "xmlSecHidden"]
    );
    assert_eq!(undeclared(&exports[1..2], &declared), Vec::<&str>::new());
}

#[test]
fn an_import_library_is_not_the_static_library() {
    // Each Windows toolchain names its import library after its static
    // library's extension; case does not decide.
    for archive in ["libx.a", "x.lib", "X.LIB", "/t/debug/libxml_sec_xmlsec1.a"] {
        assert!(is_archive(Path::new(archive)), "{archive}");
    }
    for other in [
        "x.dll.lib",
        "libx.dll.a",
        "X.DLL.LIB",
        "libx.so",
        "x.dll",
        "x.rlib",
    ] {
        assert!(!is_archive(Path::new(other)), "{other}");
    }
}

#[test]
fn the_static_build_prints_its_native_libraries_without_colour() {
    // The native libraries are read from rustc's rendered note, which a
    // coloured terminal setting (CI's `CARGO_TERM_COLOR=always`) ends with
    // an escape sequence that would become part of the last library name.
    let step = static_build_step("x86_64-unknown-linux-gnu", "x86_64-unknown-linux-gnu");
    assert_eq!(step.program, "cargo");
    assert!(
        step.args.contains(&"--color=never".to_owned()),
        "{:?}",
        step.args
    );
    assert!(step.args.ends_with(&[
        "--".to_owned(),
        "--print".to_owned(),
        "native-static-libs".to_owned()
    ]));
    assert!(!step.args.contains(&"--target".to_owned()));
    let cross = static_build_step("i686-unknown-linux-gnu", "x86_64-unknown-linux-gnu");
    assert!(cross.args.contains(&"i686-unknown-linux-gnu".to_owned()));
}

#[test]
fn the_native_libraries_are_those_rustc_names() {
    // The note is one line among cargo's messages; every token is a linker
    // argument, MSVC library names included.
    let output = "{\"reason\":\"compiler-artifact\"}\n\
                  note: native-static-libs: -lSystem -lc -lm\n";
    assert_eq!(
        native_libraries(output).unwrap(),
        ["-lSystem", "-lc", "-lm"]
    );
    let msvc = "note: native-static-libs: kernel32.lib ntdll.lib\n";
    assert_eq!(
        native_libraries(msvc).unwrap(),
        ["kernel32.lib", "ntdll.lib"]
    );
    assert!(native_libraries("no note here\n").is_err());
}

#[test]
fn the_layout_program_starts_with_the_data_model() {
    // The data model leads, so a snapshot of another data model differs at
    // its first lines; the baseline records follow unchanged.
    let baseline = r#"{"structs":[{"name":"_S","fields":[{"name":"a"}]}],"enums":[]}"#;
    let program = abi_layout_program(baseline).unwrap();
    let model = program.find("data-model pointer").unwrap();
    assert!(model < program.find("struct _S").unwrap());
    for label in ["long", "size_t", "time_t"] {
        assert!(program.contains(&format!("data-model {label}")), "{label}");
    }
    assert!(program.starts_with("#include <time.h>\n"));
    // MinGW's C runtime has no `%zu`.
    assert!(!program.contains("%zu"));
    let real = abi_layout_program(&read("compatibility/libxmlsec1-abi-linux-x86_64.json")).unwrap();
    assert!(real.contains("offsetof(struct _xmlSecTransformCtx, enabledTransforms)"));
}

#[test]
fn the_probe_calls_every_exported_klass_getter_by_its_shape() {
    // A list klass begins with its name, every other klass with its sizes;
    // data exports and functions that are not getters are not called.
    let exports = [
        export("xmlSecTransformBase64GetKlass", true),
        export("xmlSecStringListGetKlass", true),
        export("xmlSecInit", true),
        export("xmlSecNameGetKlass", false),
        export("xsTreeGetKlass", true),
    ];
    let program = probe_program(&exports, &BTreeSet::new());
    assert!(program.contains("const struct abi_klass *xmlSecTransformBase64GetKlass(void);"));
    assert!(program.contains("const struct abi_list_klass *xmlSecStringListGetKlass(void);"));
    assert!(program.contains("k == xmlSecTransformBase64GetKlass()"));
    assert!(!program.contains("xmlSecNameGetKlass"));
    assert!(!program.contains("xsTreeGetKlass"));
    // The version and both checks are recorded, with reporting disabled
    // before any getter runs.
    assert!(program.contains("XMLSEC_VERSION_MAJOR"));
    assert!(program.contains("SUBMINOR, 0)") && program.contains("SUBMINOR, 1)"));
    // The crypto library is loaded before it is initialized: each call is
    // its own statement, never an argument of another call, whose order of
    // evaluation C leaves unspecified (MSVC goes right to left).
    let loaded = program
        .find("int loaded = xmlSecCryptoDLLoadLibrary")
        .unwrap();
    let app = program.find("int app = xmlSecCryptoAppInit").unwrap();
    let crypto = program.find("int crypto = xmlSecCryptoInit").unwrap();
    assert!(loaded < app && app < crypto);
    assert!(!program.contains("printf(\"crypto %d %d %d\\n\", xmlSec"));
    let silenced = program.find("xmlSecErrorsSetCallback(NULL)").unwrap();
    assert!(
        silenced
            < program
                .find("k == xmlSecTransformBase64GetKlass()")
                .unwrap()
    );
    assert!(!program.contains("%zu"));
}

#[test]
fn the_probe_records_every_exported_string_on_every_format() {
    // PE and Mach-O exports carry no object size, so the probe measures the
    // exported strings themselves: their storage size (length and its NUL)
    // and value, the same on every tuple. Only data exports the headers
    // declare as strings are read; a function of the same prefix is not.
    let exports = [
        export("xmlSecNs", false),
        export("xmlSecNodeSignature", false),
        export("xmlSecInit", true),
        export("xmlSecOther", false),
    ];
    let strings: BTreeSet<String> = ["xmlSecNs", "xmlSecNodeSignature", "xmlSecInit"]
        .map(str::to_owned)
        .into();
    let program = probe_program(&exports, &strings);
    assert!(program.contains("ABI_IMPORT extern const unsigned char xmlSecNs[];"));
    // The value is written as hex: a string holding a line feed
    // (`xmlSecStringLF`) or a carriage return would otherwise split its
    // record, and two such strings of one length would read alike.
    assert!(program.contains(
        "printf(\"xmlSecNs size=%lu value=\", \
         (unsigned long)strlen((const char *)xmlSecNs) + 1); abi_hex(xmlSecNs);"
    ));
    assert!(program.contains("static void abi_hex(const unsigned char *s)"));
    assert!(program.contains("printf(\"%02x\", (unsigned int)*s);"));
    assert!(!program.contains("value=%s"));
    assert!(program.contains("xmlSecNodeSignature size="));
    assert!(!program.contains("xmlSecInit size="));
    assert!(!program.contains("xmlSecOther"));
    // A DLL's data is reached through its import, which MSVC declares;
    // a static library's directly.
    assert!(program.contains("#if defined(_WIN32) && !defined(XMLSEC_STATIC)"));
    assert!(program.contains("#define ABI_IMPORT __declspec(dllimport)"));
    assert!(program.contains("#include <string.h>"));
}

#[test]
fn a_difference_names_both_sides_and_the_first_line() {
    // A missing, an extra and a changed line each differ.
    let committed = ("committed", "a\nb\n");
    assert_eq!(line_difference(committed, ("generated", "a\nb\n")), None);
    assert_eq!(
        line_difference(committed, ("generated", "a\nc\n")).unwrap(),
        "line 2: committed Some(\"b\"), generated Some(\"c\")"
    );
    assert!(line_difference(committed, ("generated", "a\n")).is_some_and(|d| d.contains("None")));
    assert!(
        line_difference(("shared", "a\n"), ("static", "a\nb\n"))
            .is_some_and(|d| d.starts_with("line 2: shared None, static"))
    );
}

#[test]
fn the_abi_options_are_generate_and_a_target() {
    let parse = |args: &[&str]| abi_options(args.iter().map(|arg| (*arg).to_owned()));
    let options = parse(&[]).unwrap();
    assert!(!options.generate && options.target.is_none());
    let options = parse(&["--target", "i686-unknown-linux-gnu", "--generate"]).unwrap();
    assert!(options.generate);
    assert_eq!(options.target.as_deref(), Some("i686-unknown-linux-gnu"));
    // A repeated option, a target without its triple and anything else are
    // usage errors.
    for wrong in [
        &["--generate", "--generate"][..],
        &["--target"][..],
        &["--target", "a", "--target", "b"][..],
        &["--sanitize"][..],
    ] {
        assert!(parse(wrong).is_none(), "{wrong:?}");
    }
}
