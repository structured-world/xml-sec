use super::{create_output, oldest_toolchain, package_manifest, packaged_name, qualify, stage};
use crate::repo::{Run, Step, root};
use serde_json::{Value, json};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use toml_edit::DocumentMut;

fn crate_manifest() -> String {
    std::fs::read_to_string(root().join(super::MANIFEST)).unwrap()
}

fn parsed(manifest: &str) -> DocumentMut {
    package_manifest(manifest).unwrap().parse().unwrap()
}

#[test]
fn the_derived_manifest_names_nothing_outside_the_package() {
    // A path out of the package resolves in the checkout and nowhere else, and
    // an inherited key has no workspace to come from.
    let text = package_manifest(&crate_manifest()).unwrap();
    assert!(!text.contains(".."), "{text}");
    assert!(!text.contains("workspace"), "{text}");
    let derived: DocumentMut = text.parse().unwrap();
    assert!(derived.get("lib").is_none());
    let dev = derived["dev-dependencies"].as_table().unwrap();
    assert_eq!(
        dev.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        ["peresil"]
    );
    // Dependencies, versions and metadata stay the crate's own.
    let own: DocumentMut = crate_manifest().parse().unwrap();
    for table in ["package", "dependencies"] {
        assert_eq!(derived[table].to_string(), own[table].to_string());
    }
    // Cargo refuses to upload a package that says `publish = false`.
    assert!(derived["package"].get("publish").is_none());
    // The shared sources test features the package lacks; rustc must know them.
    let known = derived["lints"]["rust"]["unexpected_cfgs"]["check-cfg"][0]
        .as_str()
        .unwrap();
    assert_eq!(
        known,
        r#"cfg(feature, values("embedded", "benchmark-internals"))"#
    );
    assert!(derived["features"].get("benchmark-internals").is_none());
}

#[test]
fn only_targets_outside_the_package_are_dropped() {
    let manifest = r#"
[package]
name = "engine"
[lib]
path = "../../src/engine.rs"
[features]
[lints]
workspace = true
[[example]]
name = "outside"
path = "../../benchmarks/outside.rs"
[[example]]
name = "inside"
path = "examples/inside.rs"
[dependencies]
[dev-dependencies]
"#;
    let derived = parsed(manifest);
    let examples: Vec<_> = derived["example"]
        .as_array_of_tables()
        .unwrap()
        .iter()
        .map(|example| example["name"].as_str().unwrap())
        .collect();
    assert_eq!(examples, ["inside"]);
}

#[test]
fn a_dependency_outside_the_registry_is_refused() {
    // Cargo would package a path dependency with a version and fail only at
    // publication; one inherited from the workspace could hide a path.
    for (dependency, name) in [
        (r#"local = { path = "../local", version = "1" }"#, "local"),
        ("shared = { workspace = true }", "shared"),
    ] {
        let manifest = format!(
            "[lib]\n[features]\n[lints]\n[dependencies]\n{dependency}\n[dev-dependencies]\n"
        );
        let error = package_manifest(&manifest).unwrap_err();
        assert!(error.contains(name), "{error}");
    }
    let error = package_manifest("[lib]\n").unwrap_err();
    assert!(error.contains("[features]"), "{error}");
    assert!(package_manifest("[lib").is_err());
}

#[test]
fn packaged_files_keep_their_place_below_each_entry() {
    let name = |name, from, to| packaged_name(name, from, to).unwrap();
    assert_eq!(
        name("src/xslt_crate.rs", "src/xslt_crate.rs", "src/lib.rs"),
        Path::new("src/lib.rs")
    );
    assert_eq!(
        name("a/examples/deep/x.rs", "a/examples", "examples"),
        Path::new("examples/deep/x.rs")
    );
    assert!(packaged_name("src/xslt_crate.rs", "src/xslt", "src/xslt").is_err());
}

#[test]
fn the_staged_package_holds_the_library_and_its_notices() {
    let directory = tempfile::tempdir().unwrap();
    stage(&root(), directory.path()).unwrap();
    for name in [
        "Cargo.toml",
        "README.md",
        "LICENSE",
        "LICENSE-THIRD-PARTY",
        "examples/resources.rs",
        "examples/transform.rs",
        "tests/package.rs",
        "src/xslt/lib.rs",
        "src/sxd_document/lib.rs",
        "src/sxd_xpath/lib.rs",
        "src/xml_input/shared.rs",
        "src/hard_limits/xpath.rs",
    ] {
        assert!(directory.path().join(name).is_file(), "{name}");
    }
    let bytes = |path: PathBuf| std::fs::read(path).unwrap();
    assert_eq!(
        bytes(directory.path().join("src/lib.rs")),
        bytes(root().join("src/xslt_crate.rs"))
    );
    // The oracle corpus and the tests that read it stay in the repository.
    assert!(!directory.path().join("tests/fixtures").exists());
    assert!(!directory.path().join("tests/libxslt_oracle.rs").exists());
}

fn metadata(extra: &Value) -> Value {
    let registry = "registry+https://github.com/rust-lang/crates.io-index";
    let mut packages = vec![
        json!({ "name": "xml-sec-xslt", "source": null, "rust_version": "1.92" }),
        json!({ "name": "url", "source": registry }),
    ];
    if !extra.is_null() {
        packages.push(extra.clone());
    }
    json!({ "packages": packages })
}

#[test]
fn the_archive_must_resolve_from_the_registry_without_the_xml_security_core() {
    assert_eq!(oldest_toolchain(&metadata(&Value::Null)).unwrap(), "1.92");
    let registry = "registry+https://github.com/rust-lang/crates.io-index";
    for (extra, expected) in [
        (json!({ "name": "xml-sec", "source": registry }), "xml-sec"),
        (
            json!({ "name": "xml-sec-xml-input", "source": registry }),
            "xml-sec-xml-input",
        ),
        (json!({ "name": "local", "source": null }), "local"),
        (
            json!({ "name": "forked", "source": "git+https://example.test/forked#0123abc" }),
            "forked",
        ),
        (
            json!({ "name": "mirrored", "source": "registry+https://example.test/index" }),
            "mirrored",
        ),
    ] {
        let error = oldest_toolchain(&metadata(&extra)).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
    let undeclared = json!({ "packages": [{ "name": "xml-sec-xslt", "source": null }] });
    assert!(oldest_toolchain(&undeclared).is_err());
    assert!(oldest_toolchain(&json!({})).is_err());
}

/// Records every step; the one whose line starts with `fail` exits 37.
struct Recorder {
    fail: Option<&'static str>,
    metadata: Value,
    calls: Vec<(String, PathBuf)>,
}

impl Recorder {
    fn new(fail: Option<&'static str>, metadata: Value) -> Self {
        Self {
            fail,
            metadata,
            calls: Vec::new(),
        }
    }

    fn outcome(&mut self, step: &Step) -> ExitStatus {
        let line = format!("{} {}", step.program, step.args.join(" "));
        assert_eq!(
            step.env,
            [("CARGO_TARGET_DIR".to_owned(), "/out/build".to_owned())]
        );
        let failed = self.fail.is_some_and(|fail| line.starts_with(fail));
        self.calls.push((line, step.directory.clone().unwrap()));
        ExitStatus::from_raw(if failed { 37 << 8 } else { 0 })
    }
}

impl Run for Recorder {
    fn status(&mut self, step: &Step) -> Result<ExitStatus, String> {
        Ok(self.outcome(step))
    }

    fn stdout(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        Ok((self.outcome(step), self.metadata.to_string()))
    }

    fn combined(&mut self, _: &Step) -> Result<(ExitStatus, String), String> {
        Err("no step captures both streams".into())
    }
}

fn qualified(recorder: &mut Recorder) -> Result<(), crate::repo::Failure> {
    qualify(recorder, Path::new("/out"), |build| {
        assert_eq!(build, Path::new("/out/build"));
        Ok("/out/build/package/engine".into())
    })
}

#[test]
fn everything_after_packaging_runs_in_the_unpacked_archive() {
    let mut recorder = Recorder::new(None, metadata(&Value::Null));
    qualified(&mut recorder).unwrap();
    let (package, archive) = recorder.calls.split_first().unwrap();
    assert_eq!(
        package,
        &("cargo package".to_owned(), PathBuf::from("/out/source"))
    );
    assert!(
        archive
            .iter()
            .all(|(_, directory)| directory == Path::new("/out/build/package/engine"))
    );
    let lines: Vec<&str> = archive.iter().map(|(line, _)| line.as_str()).collect();
    assert_eq!(
        lines,
        [
            "cargo metadata --format-version 1 --all-features",
            "cargo clippy --all-targets -- -D warnings",
            "cargo nextest run",
            "cargo clippy --all-targets --no-default-features -- -D warnings",
            "cargo nextest run --no-default-features",
            "cargo test --doc",
            "cargo run --example resources",
            "cargo run --example transform",
            "rustup toolchain install 1.92 --profile minimal",
            "rustup run 1.92 cargo nextest run --test package",
        ]
    );
}

#[test]
fn a_failed_step_ends_the_qualification_with_its_status() {
    for (fail, calls) in [
        ("cargo package", 1),
        ("cargo metadata", 2),
        ("cargo nextest", 4),
        ("cargo clippy --all-targets --no-default-features", 5),
        ("cargo nextest run --no-default-features", 6),
        ("rustup run", 11),
    ] {
        let mut recorder = Recorder::new(Some(fail), metadata(&Value::Null));
        assert_eq!(qualified(&mut recorder).unwrap_err().code, 37, "{fail}");
        assert_eq!(recorder.calls.len(), calls, "{fail}");
    }
    // A graph that reaches the core stops before anything is built from it.
    let core = json!({ "name": "xml-sec", "source": "registry+x" });
    let mut recorder = Recorder::new(None, metadata(&core));
    let failure = qualified(&mut recorder).unwrap_err();
    assert!(failure.message.contains("depends on xml-sec"));
    assert_eq!(recorder.calls.len(), 2);
}

#[test]
fn the_output_directory_is_new_and_outside_the_repository() {
    let directory = tempfile::tempdir().unwrap();
    let repository = directory.path().join("repository");
    std::fs::create_dir(&repository).unwrap();
    let inside = repository.join("out");
    let error = create_output(&repository, &inside).unwrap_err();
    assert!(error.contains("inside the repository"), "{error}");
    assert!(!inside.exists());

    let outside = directory.path().join("out");
    let created = create_output(&repository, &outside).unwrap();
    assert!(created.is_dir());
    assert!(create_output(&repository, &outside).is_err());
}
