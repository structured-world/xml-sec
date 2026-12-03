use super::cmake::{self, Shared};
use super::notices::{is_notice_file, render};
use super::*;
use serde_json::json;
use std::collections::BTreeMap;

fn args(text: &str) -> impl Iterator<Item = String> {
    text.split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .into_iter()
}

#[test]
fn options_name_a_package_and_an_absolute_prefix() {
    let options = parse(args("xmlsec1-rs --prefix /usr --libdir lib64 --check")).unwrap();
    assert_eq!(options.package, Package::Xmlsec1Rs);
    assert_eq!(options.prefix, PathBuf::from("/usr"));
    assert_eq!(options.libdir, "lib64");
    assert!(options.check && !options.coexist);
    assert_eq!(parse(args("xml-sec --prefix /p")).unwrap().libdir, "lib");
}

#[test]
fn invalid_options_are_refused() {
    // An unknown package, a relative prefix or libdir outside the prefix,
    // a missing value, an unknown flag, and coexistence for a package that
    // is not the libxmlsec1-compatible one.
    for line in [
        "libxmlsec1 --prefix /p",
        "xml-sec --prefix relative",
        "xml-sec --prefix /p --libdir /abs",
        "xml-sec --prefix /p --libdir lib/../lib64",
        "xml-sec --prefix",
        "xml-sec --prefix /p --unknown",
        "xml-sec --prefix /p --coexist",
        "",
    ] {
        assert!(parse(args(line)).is_err(), "{line}");
    }
}

#[test]
fn packages_select_their_crates() {
    assert_eq!(
        Package::Xmlsec1Rs.cargo_selection(),
        ["-p", "xml-sec-xmlsec1"]
    );
    // The FIPS crate is its own workspace, selected by manifest.
    assert_eq!(
        Package::XmlSecFips.cargo_selection(),
        ["--manifest-path", "crates/xml-sec-capi-fips/Cargo.toml"]
    );
    assert!(
        Package::Xmlsec1Rs
            .license_files()
            .contains(&"crates/xml-sec-xmlsec1/include/xmlsec/Copyright")
    );
    assert!(
        !Package::XmlSec
            .license_files()
            .iter()
            .any(|file| file.contains("Copyright"))
    );
    assert!(
        Package::XmlSecFips
            .consumer()
            .contains("xs_provider_new_aws_lc_fips")
    );
    for package in [Package::Xmlsec1Rs, Package::XmlSec, Package::XmlSecFips] {
        assert_eq!(Package::parse(package.name()), Some(package));
    }
}

#[test]
fn staging_places_the_prefix_under_the_destdir() {
    assert_eq!(staged(None, Path::new("/usr")), PathBuf::from("/usr"));
    assert_eq!(
        staged(Some(Path::new("/stage")), Path::new("/usr/local")),
        PathBuf::from("/stage/usr/local")
    );
}

#[test]
fn the_configured_flags_complete_the_cflags_line_once() {
    let pc = "Name: x\nCflags: -I${includedir}/x\nLibs: -lx\n";
    let completed = completed_pc(pc, "-DA=1 -DB=1").unwrap();
    assert_eq!(
        completed,
        "Name: x\nCflags: -I${includedir}/x -DA=1 -DB=1\nLibs: -lx\n"
    );
    // A cargo-c release that writes the flags itself leaves nothing to add.
    assert_eq!(completed_pc(&completed, "-DA=1 -DB=1").unwrap(), completed);
    assert_eq!(
        completed_pc("Cflags: \n", "-DA=1").unwrap(),
        "Cflags: -DA=1\n"
    );
    assert!(completed_pc("Name: x\n", "-DA=1").is_err());
}

#[test]
fn shared_libraries_are_found_by_their_installed_names() {
    let elf = [
        ("libx.so".to_owned(), true),
        ("libx.so.1".to_owned(), true),
        ("libx.so.1.3.14".to_owned(), false),
        ("libx.a".to_owned(), false),
    ];
    assert_eq!(
        unix_shared("x", &elf, None),
        Some(Shared::Unix {
            file: "libx.so.1.3.14".into(),
            soname: "libx.so.1".into()
        })
    );
    // 0.0.x: the SONAME is the full version, a single file.
    let single = [
        ("libx.so".to_owned(), true),
        ("libx.so.0.0.0".to_owned(), false),
    ];
    assert_eq!(
        unix_shared("x", &single, None),
        Some(Shared::Unix {
            file: "libx.so.0.0.0".into(),
            soname: "libx.so.0.0.0".into()
        })
    );
    let macho = [
        ("libx.dylib".to_owned(), true),
        ("libx.1.dylib".to_owned(), true),
        ("libx.1.3.14.dylib".to_owned(), false),
    ];
    assert_eq!(
        unix_shared("x", &macho, Some("/usr/lib")),
        Some(Shared::Unix {
            file: "libx.1.3.14.dylib".into(),
            soname: "/usr/lib/libx.1.dylib".into()
        })
    );
    // A library of another name in the same directory is not ours.
    assert_eq!(unix_shared("y", &elf, None), None);
}

fn cmake_package() -> cmake::Package {
    cmake::Package {
        name: "x".into(),
        namespace: "X".into(),
        target: "x".into(),
        version: "1.3.14".into(),
        libdir: "lib/x86_64-linux-gnu".into(),
        bindir: "bin".into(),
        includedir: "include/x".into(),
        compile_flags: Some("-include a.h -include b.h -DA=1".into()),
        shared: Some(Shared::Unix {
            file: "libx.so.1.3.14".into(),
            soname: "libx.so.1".into(),
        }),
        static_file: Some("libx.a".into()),
        link_libraries: cmake::link_libraries("-lpthread -framework Security"),
        pointer_bytes: 8,
    }
}

#[test]
fn the_cmake_package_imports_the_shared_and_the_static_library() {
    let config = cmake_package().render_config();
    // libdir/cmake/x is four levels below the prefix.
    assert!(config.contains("\"${CMAKE_CURRENT_LIST_DIR}/../../../..\" ABSOLUTE"));
    assert!(config.contains("add_library(X::x SHARED IMPORTED)"));
    assert!(config.contains(
        "IMPORTED_LOCATION \"${_cargo_c_import_prefix}/lib/x86_64-linux-gnu/libx.so.1.3.14\""
    ));
    assert!(config.contains("IMPORTED_SONAME \"libx.so.1\""));
    assert!(config.contains("add_library(X::x-static STATIC IMPORTED)"));
    assert!(config.contains("INTERFACE_LINK_LIBRARIES \"pthread;-framework Security\""));
    // One SHELL: group, so CMake keeps both `-include` pairs.
    assert!(config.contains("INTERFACE_COMPILE_OPTIONS \"SHELL:-include a.h -include b.h -DA=1\""));
    assert!(
        config.contains("INTERFACE_INCLUDE_DIRECTORIES \"${_cargo_c_import_prefix}/include/x\"")
    );
    assert!(config.ends_with("unset(_cargo_c_import_prefix)\n"));

    let mut windows = cmake_package();
    windows.libdir = "lib".into();
    windows.shared = Some(Shared::Windows {
        dll: "x.dll".into(),
        import_library: "x.dll.lib".into(),
    });
    windows.static_file = None;
    let config = windows.render_config();
    assert!(config.contains("IMPORTED_LOCATION \"${_cargo_c_import_prefix}/bin/x.dll\""));
    assert!(config.contains("IMPORTED_IMPLIB \"${_cargo_c_import_prefix}/lib/x.dll.lib\""));
    assert!(!config.contains("-static"));
}

#[test]
fn the_cmake_version_rules_quote_every_dereference() {
    let version = cmake_package().render_version();
    assert!(version.contains("set(PACKAGE_VERSION \"1.3.14\")"));
    assert!(version.contains("if(\"${PACKAGE_FIND_VERSION}\" STREQUAL \"\")"));
    assert!(version.contains("elseif(\"${PACKAGE_FIND_VERSION_MAJOR}\" STREQUAL \"1\")"));
    assert!(version.contains("NOT \"${CMAKE_SIZEOF_VOID_P}\" STREQUAL \"8\""));
    let mut zero = cmake_package();
    zero.version = "0.0.0".into();
    assert!(
        zero.render_version()
            .contains("STREQUAL \"0\" AND \"${PACKAGE_FIND_VERSION_MINOR}\" STREQUAL \"0\"")
    );
}

#[test]
fn consumer_flags_are_split_as_pkg_config_splits_them() {
    // A quoted define or include path stays one compiler argument.
    assert_eq!(
        cmake::shell_words(r#"-DA=1  -DNAME="hello world" -I'/opt/my dir' -DB=a\ b"#).unwrap(),
        ["-DA=1", "-DNAME=hello world", "-I/opt/my dir", "-DB=a b"]
    );
    assert!(cmake::shell_words("-DA=\"open").is_err());
    assert!(cmake::shell_words("-DA='open").is_err());
}

#[test]
fn link_items_from_pkg_config() {
    assert_eq!(
        cmake::link_libraries("-lkernel32 ws2_32.lib -l:libstd.so -Wl,-z,now"),
        ["kernel32", "ws2_32.lib", "-l:libstd.so", "-Wl,-z,now"]
    );
}

/// A resolved graph: `root` (a member) depends on `a` normally, on `b` as a
/// build dependency and on `macros` (a proc-macro); `a` depends on `c` and
/// on the member `sibling`.
fn metadata(c_license: Option<&str>) -> Value {
    let package = |id: &str, license: Option<&str>, proc_macro: bool| {
        json!({
            "id": id, "name": id, "version": "1.0.0", "license": license,
            "license_file": null, "repository": format!("https://example.org/{id}"),
            "manifest_path": format!("/registry/{id}/Cargo.toml"),
            "targets": [{"kind": [if proc_macro { "proc-macro" } else { "lib" }]}]
        })
    };
    let normal = json!([{"kind": null}]);
    let build = json!([{"kind": "build"}]);
    json!({
        "workspace_members": ["root", "sibling"],
        "packages": [
            package("root", Some("MIT"), false),
            package("sibling", Some("MIT"), false),
            package("a", Some("MIT OR Apache-2.0"), false),
            package("b", Some("MIT"), false),
            package("c", c_license, false),
            package("macros", Some("MIT"), true),
        ],
        "resolve": {"nodes": [
            {"id": "root", "deps": [
                {"pkg": "a", "dep_kinds": normal},
                {"pkg": "b", "dep_kinds": build},
                {"pkg": "macros", "dep_kinds": normal}
            ]},
            {"id": "a", "deps": [
                {"pkg": "c", "dep_kinds": normal},
                {"pkg": "sibling", "dep_kinds": normal}
            ]},
            {"id": "b", "deps": []}, {"id": "c", "deps": []},
            {"id": "sibling", "deps": []}, {"id": "macros", "deps": []}
        ]}
    })
}

fn files() -> BTreeMap<PathBuf, &'static str> {
    BTreeMap::from([
        (PathBuf::from("/registry/a/LICENSE-MIT"), "a MIT text\n"),
        (PathBuf::from("/registry/a/src.rs"), "code"),
        (PathBuf::from("/registry/c/COPYING"), "c terms"),
    ])
}

fn rendered(metadata: &Value) -> Result<String, String> {
    let files = files();
    render(
        metadata,
        "root",
        |directory| {
            files
                .keys()
                .filter(|path| path.parent() == Some(directory))
                .cloned()
                .collect()
        },
        |path| {
            files
                .get(path)
                .map(|text| (*text).to_owned())
                .ok_or_else(|| format!("no {}", path.display()))
        },
    )
}

#[test]
fn notices_cover_the_linked_crates_only() {
    let text = rendered(&metadata(Some("MIT"))).unwrap();
    assert!(text.contains("a 1.0.0\n=======\nLicense: MIT OR Apache-2.0\n"));
    assert!(text.contains("--- LICENSE-MIT ---\n\na MIT text\n"));
    assert!(text.contains("c 1.0.0"));
    assert!(text.contains("--- COPYING ---\n\nc terms\n"));
    // Not linked: a build dependency and a proc-macro crate; covered by the
    // project's own license: workspace members.
    for absent in ["b 1.0.0", "macros 1.0.0", "root 1.0.0", "sibling 1.0.0"] {
        assert!(!text.contains(absent), "{absent}");
    }
    assert!(!text.contains("src.rs"));
}

#[test]
fn a_linked_crate_without_license_information_fails() {
    // `c` ships a COPYING file, so its terms are known without an expression.
    assert!(rendered(&metadata(None)).is_ok());
    let mut bare = metadata(None);
    bare["packages"][4]["manifest_path"] = json!("/registry/bare/Cargo.toml");
    let error = rendered(&bare).unwrap_err();
    assert!(error.contains("c 1.0.0 declares no license"), "{error}");
    assert!(rendered(&json!({"packages": []})).is_err());
}

#[test]
fn notice_file_names() {
    for name in [
        "LICENSE",
        "license-mit",
        "LICENCE.txt",
        "COPYING",
        "NOTICE",
        "UNLICENSE",
        "COPYRIGHT",
    ] {
        assert!(is_notice_file(name), "{name}");
    }
    for name in ["README.md", "Cargo.toml", "src"] {
        assert!(!is_notice_file(name), "{name}");
    }
}

#[test]
fn installed_files_are_relative_to_the_prefix() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(directory.path().join("lib/pkgconfig")).unwrap();
    std::fs::write(directory.path().join("lib/pkgconfig/x.pc"), "").unwrap();
    std::fs::write(directory.path().join("README"), "").unwrap();
    assert_eq!(
        installed_files(directory.path()),
        BTreeSet::from([PathBuf::from("README"), PathBuf::from("lib/pkgconfig/x.pc")])
    );
}
