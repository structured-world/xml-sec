use super::cmake::{self, Shared};
use super::notices::{is_notice_file, render};
use super::*;
use serde_json::json;
use std::collections::BTreeMap;

/// An absolute path on the host: `/p` has no drive on Windows.
const PREFIX: &str = if cfg!(windows) { r"C:\p" } else { "/p" };

/// The words of `text`, with `{p}` replaced by [`PREFIX`].
fn args(text: &str) -> impl Iterator<Item = String> {
    text.split_whitespace()
        .map(|word| word.replace("{p}", PREFIX))
        .collect::<Vec<_>>()
        .into_iter()
}

#[test]
fn options_name_a_package_and_an_absolute_prefix() {
    let options = parse(args("xmlsec1-rs --prefix {p} --libdir lib64/x --check")).unwrap();
    assert_eq!(options.package, Package::Xmlsec1Rs);
    assert_eq!(options.prefix, PathBuf::from(PREFIX));
    assert_eq!(options.libdir, "lib64/x");
    assert!(options.check && !options.coexist);
    assert_eq!(parse(args("xml-sec --prefix {p}")).unwrap().libdir, "lib");
    assert!(
        parse(args("xmlsec1-rs --prefix {p} --coexist"))
            .unwrap()
            .coexist
    );
}

#[test]
fn invalid_options_are_refused() {
    // An unknown package, a relative prefix or libdir outside the prefix,
    // a libdir whose `.` would deepen the CMake prefix computation, a
    // missing value, an unknown flag, coexistence for a package that is not
    // the libxmlsec1-compatible one, and coexistence with a destdir, which
    // would modify the prefix itself rather than the staged copy.
    for line in [
        "libxmlsec1 --prefix {p}",
        "xml-sec --prefix relative",
        "xml-sec --prefix {p} --libdir /abs",
        "xml-sec --prefix {p} --libdir lib/../lib64",
        "xml-sec --prefix {p} --libdir lib/./x",
        "xml-sec --prefix {p} --libdir ./lib",
        "xml-sec --prefix",
        "xml-sec --prefix {p} --unknown",
        "xml-sec --prefix {p} --coexist",
        "xmlsec1-rs --prefix {p} --destdir {p} --coexist",
        "xmlsec1-rs --prefix {p} --check --coexist",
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

/// A directory entry: a regular file, or a symlink to `target`.
fn entry(name: &str, target: Option<&str>) -> (String, Option<String>) {
    (name.to_owned(), target.map(str::to_owned))
}

#[test]
fn shared_libraries_are_found_by_their_installed_names() {
    let elf = [
        entry("libx.so", Some("libx.so.1.3.14")),
        entry("libx.so.1", Some("libx.so.1.3.14")),
        entry("libx.so.1.3.14", None),
        entry("libx.a", None),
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
        entry("libx.so", Some("libx.so.0.0.0")),
        entry("libx.so.0.0.0", None),
    ];
    assert_eq!(
        unix_shared("x", &single, None),
        Some(Shared::Unix {
            file: "libx.so.0.0.0".into(),
            soname: "libx.so.0.0.0".into()
        })
    );
    let macho = [
        entry("libx.dylib", Some("libx.1.3.14.dylib")),
        entry("libx.1.dylib", Some("libx.1.3.14.dylib")),
        entry("libx.1.3.14.dylib", None),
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

#[test]
fn an_upgrade_imports_the_library_it_just_installed() {
    // Files of earlier versions stay in the prefix: an older release of the
    // same major and the SONAME link of an older major. The installed
    // links name the new file, so the file and the SONAME agree.
    let upgraded = [
        entry("libx.so.0", Some("libx.so.0.9.0")),
        entry("libx.so.0.9.0", None),
        entry("libx.so.1.3.13", None),
        entry("libx.so", Some("libx.so.1.3.14")),
        entry("libx.so.1", Some("libx.so.1.3.14")),
        entry("libx.so.1.3.14", None),
    ];
    assert_eq!(
        unix_shared("x", &upgraded, None),
        Some(Shared::Unix {
            file: "libx.so.1.3.14".into(),
            soname: "libx.so.1".into()
        })
    );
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
        static_defines: vec!["X_STATIC=1".into()],
        link_libraries: cmake::link_libraries("-lpthread -framework Security"),
        pointer_bytes: 8,
    }
}

/// The text of the target block `target` in a rendered configuration.
fn target_block<'a>(config: &'a str, target: &str) -> &'a str {
    let start = config
        .find(&format!("add_library({target} "))
        .unwrap_or_else(|| panic!("{target}"));
    let end = config[start..].find("endif()").expect("the block end") + start;
    &config[start..end]
}

#[test]
fn only_the_static_target_defines_the_static_switch() {
    // On Windows the headers import every symbol from a DLL unless the
    // switch is defined; the shared target keeps those imports.
    let config = cmake_package().render_config();
    assert!(
        target_block(&config, "X::x-static")
            .contains("INTERFACE_COMPILE_DEFINITIONS \"X_STATIC=1\"")
    );
    assert!(!target_block(&config, "X::x").contains("X_STATIC"));
    let mut static_only = cmake_package();
    static_only.shared = None;
    assert!(
        target_block(&static_only.render_config(), "X::x")
            .contains("INTERFACE_COMPILE_DEFINITIONS \"X_STATIC=1\"")
    );
    assert_eq!(Package::Xmlsec1Rs.static_defines(), ["XMLSEC_STATIC=1"]);
    assert_eq!(Package::XmlSec.static_defines(), Vec::<String>::new());
}

#[test]
fn consumer_flags_keep_escaped_paths_whole() {
    // pkg-config escapes a space in a prefix; the compiler gets one argument.
    let args = consumer_args(
        Path::new("/s/c.c"),
        Path::new("/s/c"),
        "-I/opt/xml\\ sec/include -lx\n",
    )
    .unwrap();
    assert_eq!(
        args,
        ["/s/c.c", "-o", "/s/c", "-I/opt/xml sec/include", "-lx"]
    );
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
        shell_words(r#"-DA=1  -DNAME="hello world" -I'/opt/my dir' -DB=a\ b"#).unwrap(),
        ["-DA=1", "-DNAME=hello world", "-I/opt/my dir", "-DB=a b"]
    );
    assert!(shell_words("-DA=\"open").is_err());
    assert!(shell_words("-DA='open").is_err());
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

/// The libraries cargo-c installs for `xmlsec1-rs` on this host, with an
/// older release of the same major left from an earlier installation.
fn install_libraries(prefix: &Path) {
    let lib = prefix.join("lib");
    if cfg!(windows) {
        std::fs::create_dir_all(prefix.join("bin")).unwrap();
        std::fs::write(prefix.join("bin/xmlsec1-rs.dll"), "").unwrap();
        std::fs::write(lib.join("xmlsec1-rs.dll.lib"), "").unwrap();
        std::fs::write(lib.join("xmlsec1-rs.lib"), "").unwrap();
        return;
    }
    let (old, file) = if cfg!(target_os = "macos") {
        ("libxmlsec1-rs.1.3.13.dylib", "libxmlsec1-rs.1.3.14.dylib")
    } else {
        ("libxmlsec1-rs.so.1.3.13", "libxmlsec1-rs.so.1.3.14")
    };
    std::fs::write(lib.join(old), "").unwrap();
    std::fs::write(lib.join(file), "").unwrap();
    // The links exist on Unix only; Windows has none to create.
    #[cfg(unix)]
    let links = if cfg!(target_os = "macos") {
        ["libxmlsec1-rs.1.dylib", "libxmlsec1-rs.dylib"]
    } else {
        ["libxmlsec1-rs.so.1", "libxmlsec1-rs.so"]
    };
    #[cfg(unix)]
    for link in links {
        std::os::unix::fs::symlink(file, lib.join(link)).unwrap();
    }
    std::fs::write(lib.join("libxmlsec1-rs.a"), "").unwrap();
}

#[test]
fn an_installation_is_completed_and_refreshes_earlier_cmake_files() {
    let prefix = tempfile::tempdir().unwrap();
    let paths = Paths {
        prefix: prefix.path().to_path_buf(),
        staged: prefix.path().to_path_buf(),
        libdir: "lib".into(),
    };
    let lib = prefix.path().join("lib");
    std::fs::create_dir_all(lib.join("pkgconfig")).unwrap();
    std::fs::write(
        lib.join("pkgconfig/xmlsec1-rs.pc"),
        "Version: 1.3.14\nCflags: -I${includedir}/xmlsec1-rs\nLibs: -lxmlsec1-rs\n\
         Libs.private: -lpthread\n",
    )
    .unwrap();
    install_libraries(prefix.path());
    // The files the tool wrote for an earlier release: refreshed, not kept.
    let cmake_dir = lib.join("cmake/xmlsec1-rs");
    std::fs::create_dir_all(&cmake_dir).unwrap();
    std::fs::write(cmake_dir.join("xmlsec1-rs-config.cmake"), "stale").unwrap();
    std::fs::write(cmake_dir.join("xmlsec1-rs-config-version.cmake"), "stale").unwrap();
    // Taken before `cargo cinstall`, which leaves the files untouched.
    let before = cmake_snapshot(Package::Xmlsec1Rs, &paths);

    let manifest = std::fs::read_to_string(root().join(Package::Xmlsec1Rs.manifest())).unwrap();
    let mut graph = metadata(Some("MIT"));
    graph["packages"][0]["name"] = json!("xml-sec-xmlsec1");
    complete(Package::Xmlsec1Rs, &paths, &manifest, &graph, before).unwrap();

    let pc = std::fs::read_to_string(lib.join("pkgconfig/xmlsec1-rs.pc")).unwrap();
    let flags = c_package::consumer_cflags(&manifest).unwrap().unwrap();
    assert!(pc.contains(&format!("Cflags: -I${{includedir}}/xmlsec1-rs {flags}\n")));

    let config = std::fs::read_to_string(cmake_dir.join("xmlsec1-rs-config.cmake")).unwrap();
    assert!(config.starts_with("# CMake package configuration of xmlsec1-rs 1.3.14."));
    let static_block = target_block(&config, "XmlSec1Rs::xmlsec1-rs-static");
    assert!(static_block.contains("INTERFACE_COMPILE_DEFINITIONS \"XMLSEC_STATIC=1\""));
    assert!(static_block.contains("INTERFACE_LINK_LIBRARIES \"pthread\""));
    let shared_block = target_block(&config, "XmlSec1Rs::xmlsec1-rs");
    if cfg!(windows) {
        assert!(shared_block.contains("/bin/xmlsec1-rs.dll\""));
    } else {
        assert!(shared_block.contains("1.3.14"));
        assert!(!shared_block.contains("1.3.13"));
    }
    let version =
        std::fs::read_to_string(cmake_dir.join("xmlsec1-rs-config-version.cmake")).unwrap();
    assert!(version.contains("set(PACKAGE_VERSION \"1.3.14\")"));

    let licenses = prefix.path().join("share/licenses/xmlsec1-rs");
    for file in [
        "LICENSE",
        "LICENSE-THIRD-PARTY",
        "Copyright",
        "parser_xmloxide-LICENSE",
        "parser_roxmltree-LICENSE-APACHE",
        "parser_roxmltree-LICENSE-MIT",
    ] {
        assert!(licenses.join(file).is_file(), "{file}");
    }
    let notices = std::fs::read_to_string(licenses.join("THIRD-PARTY-NOTICES")).unwrap();
    assert!(notices.contains("a 1.0.0"));
}

#[test]
fn a_cmake_package_written_by_cargo_c_during_the_install_is_kept() {
    // A cargo-c release with CMake support wrote the files during this
    // install: they are its output, not ours to replace. An earlier
    // installation's files are never removed beforehand, so a failed
    // `cargo cinstall` leaves a working package behind.
    let prefix = tempfile::tempdir().unwrap();
    let paths = Paths {
        prefix: prefix.path().to_path_buf(),
        staged: prefix.path().to_path_buf(),
        libdir: "lib".into(),
    };
    let lib = prefix.path().join("lib");
    std::fs::create_dir_all(lib.join("pkgconfig")).unwrap();
    std::fs::write(
        lib.join("pkgconfig/xml-sec.pc"),
        "Version: 0.8.0\nCflags: -I${includedir}/xml-sec\nLibs: -lxml-sec\n",
    )
    .unwrap();
    let before = cmake_snapshot(Package::XmlSec, &paths);
    assert_eq!(before, None);
    let cmake_dir = lib.join("cmake/xml-sec");
    std::fs::create_dir_all(&cmake_dir).unwrap();
    let written = "# Generated by cargo-c: CMake package configuration of xml-sec 0.8.0.\n";
    std::fs::write(cmake_dir.join("xml-sec-config.cmake"), written).unwrap();

    let manifest = std::fs::read_to_string(root().join(Package::XmlSec.manifest())).unwrap();
    let mut graph = metadata(Some("MIT"));
    graph["packages"][0]["name"] = json!("xml-sec-capi");
    complete(Package::XmlSec, &paths, &manifest, &graph, before).unwrap();
    assert_eq!(
        std::fs::read_to_string(cmake_dir.join("xml-sec-config.cmake")).unwrap(),
        written
    );
}

#[test]
fn every_vendored_notice_the_third_party_file_names_is_installed() {
    // The full notice texts of vendored code, which LICENSE-THIRD-PARTY
    // only points to; each named file exists.
    let notices = vendored_notices(&crate::test_support::read("LICENSE-THIRD-PARTY"));
    for (source, name) in [
        ("src/parser_xmloxide/LICENSE", "parser_xmloxide-LICENSE"),
        (
            "src/parser_roxmltree/LICENSE-MIT",
            "parser_roxmltree-LICENSE-MIT",
        ),
        (
            "src/rustcrypto_sha3/LICENSE-APACHE",
            "rustcrypto_sha3-LICENSE-APACHE",
        ),
    ] {
        assert!(
            notices.contains(&(source.to_owned(), name.to_owned())),
            "{source}"
        );
    }
    assert_eq!(notices.len(), 7);
    for (source, _) in &notices {
        assert!(root().join(source).is_file(), "{source}");
    }
}

#[test]
fn cinstall_installs_into_the_named_directories() {
    // A release build by default, the configured profile otherwise; the
    // FIPS crate, its own workspace, builds into the repository's target
    // directory; a destdir stages the files without changing the prefix
    // they record.
    let target = PathBuf::from(PREFIX).join("target");
    let options = parse(args("xmlsec1-rs --prefix {p} --libdir lib64")).unwrap();
    let plain = cinstall_args(&options, None, &target);
    assert_eq!(
        &plain[..4],
        ["cinstall", "-p", "xml-sec-xmlsec1", "--release"]
    );
    for pair in [
        ["--libdir", "lib64"],
        ["--includedir", INCLUDEDIR],
        ["--datadir", DATADIR],
        ["--bindir", BINDIR],
    ] {
        assert!(plain.windows(2).any(|window| window == pair), "{pair:?}");
    }
    assert!(
        !plain
            .iter()
            .any(|arg| arg == "--destdir" || arg == "--target-dir")
    );

    let mut profiled = parse(args("xml-sec-fips --prefix {p}")).unwrap();
    profiled.profile = Some("dev".into());
    let stage = PathBuf::from(PREFIX).join("stage");
    let fips = cinstall_args(&profiled, Some(&stage), &target);
    assert_eq!(
        &fips[..7],
        [
            "cinstall",
            "--manifest-path",
            "crates/xml-sec-capi-fips/Cargo.toml",
            "--target-dir",
            &forward(&target),
            "--profile",
            "dev"
        ]
    );
    assert_eq!(&fips[fips.len() - 2..], ["--destdir", &forward(&stage)]);
}

#[test]
fn metadata_describes_the_workspace_of_the_package() {
    assert_eq!(
        metadata_args(Package::XmlSec),
        ["metadata", "--format-version", "1"]
    );
    assert_eq!(
        metadata_args(Package::XmlSecFips),
        [
            "metadata",
            "--format-version",
            "1",
            "--manifest-path",
            "crates/xml-sec-capi-fips/Cargo.toml"
        ]
    );
}

#[test]
fn every_package_names_its_cmake_identity() {
    // The manifests the packages install from configure the namespace and
    // target the consumers link; a manifest without them is refused.
    for (package, namespace, target) in [
        (Package::Xmlsec1Rs, "XmlSec1Rs", "xmlsec1-rs"),
        (Package::XmlSec, "XmlSec", "xml-sec"),
    ] {
        let manifest = std::fs::read_to_string(root().join(package.manifest())).unwrap();
        assert_eq!(
            cmake_identity(package, &manifest).unwrap(),
            (namespace.to_owned(), target.to_owned())
        );
    }
    let error = cmake_identity(Package::XmlSec, "[package]\nname = \"x\"\n").unwrap_err();
    assert!(error.contains("capi.cmake.namespace"), "{error}");
    assert!(cmake_identity(Package::XmlSec, "not = [toml").is_err());
}

#[test]
fn the_cmake_consumer_links_each_imported_target() {
    let lists = cmake_lists(Package::Xmlsec1Rs);
    assert!(
        lists.contains("find_package(xmlsec1-rs REQUIRED)"),
        "{lists}"
    );
    assert!(lists.contains("${CONSUMER_TARGET}"), "{lists}");
    assert_eq!(
        cmake_variants("XmlSec1Rs", "xmlsec1-rs"),
        [
            ("shared", "XmlSec1Rs::xmlsec1-rs".to_owned()),
            ("static", "XmlSec1Rs::xmlsec1-rs-static".to_owned()),
        ]
    );
    let base = PathBuf::from(PREFIX);
    let configure = cmake_configure_args(
        &base.join("project"),
        &base.join("build"),
        &base.join("stage"),
        "XmlSec::xml-sec",
    );
    assert_eq!(configure[0], "-S");
    assert_eq!(configure[2], "-B");
    assert_eq!(
        configure[4],
        format!("-DCMAKE_PREFIX_PATH={}", forward(&base.join("stage")))
    );
    assert_eq!(configure[5], "-DCONSUMER_TARGET=XmlSec::xml-sec");
}

#[test]
fn each_consumer_uses_its_package_api() {
    // The libxmlsec1-compatible package is consumed through xmlsec.h, the
    // clean API through xml_sec.h, and only the FIPS consumer asks for the
    // FIPS provider.
    assert!(Package::Xmlsec1Rs.consumer().contains("xmlSecInit()"));
    assert!(
        Package::XmlSec
            .consumer()
            .contains("xs_provider_new_rustcrypto")
    );
    assert!(
        Package::XmlSecFips
            .consumer()
            .contains("xs_provider_new_aws_lc_fips")
    );
    assert_eq!(Package::XmlSecFips.cargo_selection()[0], "--manifest-path");
}

#[test]
fn pkg_config_reads_a_staged_prefix_when_asked() {
    assert_eq!(
        pkg_config_query("xml-sec", None),
        ["--cflags", "--libs", "xml-sec"]
    );
    let stage = PathBuf::from(PREFIX).join("stage");
    assert_eq!(
        pkg_config_query("xmlsec1-rs", Some(&stage)),
        [
            format!("--define-variable=prefix={}", forward(&stage)),
            "--cflags".into(),
            "--libs".into(),
            "xmlsec1-rs".into()
        ]
    );
}

#[test]
fn an_installed_directory_is_searched_first() {
    assert_eq!(prepended("/new", "", ':'), "/new");
    assert_eq!(prepended("/new", "/a:/b", ':'), "/new:/a:/b");
    assert_eq!(prepended(r"C:\new", r"C:\a", ';'), r"C:\new;C:\a");
}

#[test]
fn the_loader_finds_the_installed_library() {
    // Windows loads a DLL from the binary directory; the other platforms
    // from the library directory, each through its own variable.
    let paths = Paths {
        prefix: PathBuf::from(PREFIX),
        staged: PathBuf::from(PREFIX).join("stage"),
        libdir: "lib64".into(),
    };
    let (key, directory) = loader_directory(&paths);
    if cfg!(windows) {
        assert_eq!((key, directory), ("PATH", paths.staged.join(BINDIR)));
    } else if cfg!(target_os = "macos") {
        assert_eq!(
            (key, directory),
            ("DYLD_LIBRARY_PATH", paths.staged_libdir())
        );
    } else {
        assert_eq!((key, directory), ("LD_LIBRARY_PATH", paths.staged_libdir()));
    }
    let (key, value) = library_path(&paths);
    assert!(
        value.starts_with(&loader_directory(&paths).1.display().to_string()),
        "{key}={value}"
    );
}

#[test]
fn coexistence_needs_upstream_and_replaces_none_of_its_files() {
    // The prefix must already hold libxmlsec1, found by its pkg-config file
    // under the libdir, and our installation may not share a path with it.
    let prefix = PathBuf::from(PREFIX);
    let upstream = BTreeSet::from([
        PathBuf::from("lib64/pkgconfig/xmlsec1.pc"),
        PathBuf::from("include/xmlsec1/xmlsec/xmlsec.h"),
    ]);
    assert!(upstream_present(&prefix, "lib64", &upstream).is_ok());
    let missing = upstream_present(&prefix, "lib", &upstream).unwrap_err();
    assert!(
        missing.contains("holds no upstream libxmlsec1"),
        "{missing}"
    );

    let ours = BTreeSet::from([
        PathBuf::from("lib64/pkgconfig/xmlsec1-rs.pc"),
        PathBuf::from("include/xmlsec1-rs/xmlsec/xmlsec.h"),
    ]);
    assert!(no_replaced_files(&ours, &upstream).is_ok());
    let mut clashing = ours.clone();
    clashing.insert(PathBuf::from("include/xmlsec1/xmlsec/xmlsec.h"));
    let replaced = no_replaced_files(&clashing, &upstream).unwrap_err();
    assert!(
        replaced.contains("include/xmlsec1/xmlsec/xmlsec.h"),
        "{replaced}"
    );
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
