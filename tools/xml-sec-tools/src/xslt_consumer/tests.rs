use super::{APPLICATIONS, Local, Versions, check, check_graph};
use crate::repo::{Failure, Run, Step};
use serde_json::{Value, json};
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::ExitStatus;

const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn versions() -> Versions {
    Versions {
        engine: "0.2.0".into(),
        core: "0.3.0".into(),
    }
}

fn package(name: &str, version: &str, source: Option<&str>) -> Value {
    json!({ "name": name, "version": version, "source": source })
}

/// The graph of an application, whose own packages come from `source`.
fn graph(core: bool, source: Option<&str>) -> Vec<Value> {
    let mut packages = vec![
        package("application", "0.0.0", None),
        package("url", "2.5.0", Some(REGISTRY)),
        package("xml-sec-xslt", "0.2.0", source),
    ];
    if core {
        packages.push(package("xml-sec", "0.3.0", source));
    }
    packages
}

/// Records every step; the one whose line starts with `fail` exits 37.
struct Recorder {
    fail: Option<&'static str>,
    source: Option<&'static str>,
    calls: Vec<String>,
}

impl Recorder {
    fn new(fail: Option<&'static str>, source: Option<&'static str>) -> Self {
        Self {
            fail,
            source,
            calls: Vec::new(),
        }
    }

    fn outcome(&mut self, step: &Step) -> ExitStatus {
        assert_eq!(
            step.env,
            [("CARGO_TARGET_DIR".to_owned(), "/target".to_owned())]
        );
        let directory = step.directory.as_deref().unwrap();
        // Cargo runs in a complete project: its manifest and both sources.
        for file in ["Cargo.toml", "src/main.rs", "src/engine.rs"] {
            assert!(directory.join(file).is_file(), "{file}");
        }
        let name = directory.file_name().unwrap().to_string_lossy();
        let line = format!("{name}: {}", step.args.join(" "));
        let failed = self.fail.is_some_and(|fail| line.starts_with(fail));
        self.calls.push(line);
        ExitStatus::from_raw(if failed { 37 << 8 } else { 0 })
    }
}

impl Run for Recorder {
    fn status(&mut self, step: &Step) -> Result<ExitStatus, String> {
        Ok(self.outcome(step))
    }

    fn stdout(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        let status = self.outcome(step);
        let core = self
            .calls
            .last()
            .is_some_and(|line| line.starts_with("beside"));
        let metadata = json!({ "packages": graph(core, self.source) });
        Ok((status, metadata.to_string()))
    }

    fn combined(&mut self, _: &Step) -> Result<(ExitStatus, String), String> {
        Err("no step captures both streams".into())
    }
}

fn checked(recorder: &mut Recorder, out: &Path, local: bool) -> Result<(), Failure> {
    let local = local.then_some(Local {
        engine: Path::new("/engine"),
        core: Path::new("/core"),
    });
    check(
        recorder,
        out,
        Path::new("/target"),
        &versions(),
        local.as_ref(),
    )
}

#[test]
fn a_released_version_is_used_without_naming_the_checkout() {
    // The registry run must not reach the repository through a patch or path,
    // or it would pass for a release nobody can install.
    let out = tempfile::tempdir().unwrap();
    let mut recorder = Recorder::new(None, Some(REGISTRY));
    checked(&mut recorder, out.path(), false).unwrap();
    assert_eq!(
        recorder.calls,
        [
            "alone: metadata --format-version 1",
            "alone: run",
            "beside: metadata --format-version 1",
            "beside: run",
        ]
    );
    let manifest = |name| {
        let text = std::fs::read_to_string(out.path().join(name).join("Cargo.toml")).unwrap();
        let manifest: toml_edit::DocumentMut = text.parse().unwrap();
        assert!(!text.contains("path"), "{text}");
        manifest
    };
    let alone = manifest("alone");
    assert_eq!(
        alone["dependencies"]["xml-sec-xslt"].as_str(),
        Some("=0.2.0")
    );
    assert!(alone["dependencies"].get("xml-sec").is_none());
    let beside = manifest("beside");
    let core = &beside["dependencies"]["xml-sec"];
    // A plain requirement takes a newer release once there is one, and a rerun
    // for the older release would then not test it.
    assert_eq!(core["version"].as_str(), Some("=0.3.0"));
    assert_eq!(core["features"][0].as_str(), Some("xslt"));
}

#[test]
fn local_packages_replace_exactly_what_an_application_uses() {
    let out = tempfile::tempdir().unwrap();
    let mut recorder = Recorder::new(None, None);
    checked(&mut recorder, out.path(), true).unwrap();
    let engine = "--config patch.crates-io.xml-sec-xslt.path=\"/engine\"";
    let core = "--config patch.crates-io.xml-sec.path=\"/core\"";
    assert_eq!(
        recorder.calls,
        [
            format!("alone: metadata --format-version 1 {engine}"),
            format!("alone: run {engine}"),
            format!("beside: metadata --format-version 1 {engine} {core}"),
            format!("beside: run {engine} {core}"),
        ]
    );
}

#[test]
fn a_failed_step_or_an_existing_application_stops_the_check() {
    for (fail, calls) in [
        ("alone: metadata", 1),
        ("alone: run", 2),
        ("beside: run", 4),
    ] {
        let out = tempfile::tempdir().unwrap();
        let mut recorder = Recorder::new(Some(fail), Some(REGISTRY));
        let failure = checked(&mut recorder, out.path(), false).unwrap_err();
        assert_eq!(failure.code, 37, "{fail}");
        assert_eq!(recorder.calls.len(), calls, "{fail}");
        // A second run over the first one's files would not be a new project.
        let mut recorder = Recorder::new(None, Some(REGISTRY));
        assert!(checked(&mut recorder, out.path(), false).is_err());
        assert_eq!(recorder.calls, [""; 0]);
    }
}

#[test]
fn the_graph_holds_one_engine_from_the_expected_place() {
    let [alone, beside] = &APPLICATIONS;
    let error = |application, packages: Vec<Value>, local| {
        let metadata = json!({ "packages": packages });
        check_graph(&metadata, application, &versions(), local).unwrap_err()
    };
    // Two engines of different versions are two copies in one program.
    let mut twice = graph(true, Some(REGISTRY));
    twice.push(package("xml-sec-xslt", "0.1.1", Some(REGISTRY)));
    assert!(error(beside, twice, false).contains("0.1.1"));
    // The engine alone brings no signature code.
    assert!(error(alone, graph(true, Some(REGISTRY)), false).contains("xml-sec"));
    assert!(error(beside, graph(false, Some(REGISTRY)), false).contains("expected"));
    // A newer release than the one under test proves nothing about it.
    let newer = vec![package("xml-sec-xslt", "0.2.1", Some(REGISTRY))];
    assert!(error(alone, newer, false).contains("0.2.1"));
    // A local copy cannot stand in for the registry, nor the reverse.
    assert!(error(alone, graph(false, None), false).contains("comes from null"));
    assert!(error(alone, graph(false, Some(REGISTRY)), true).contains("comes from"));
    let mut forked = graph(false, Some(REGISTRY));
    forked.push(package("forked", "1.0.0", Some("git+https://example.test")));
    assert!(error(alone, forked, false).contains("forked"));
    assert!(check_graph(&json!({}), alone, &versions(), false).is_err());
}

#[test]
fn both_versions_come_from_the_workspace() {
    let metadata = json!({ "packages": [
        package("xml-sec", "0.3.0", None),
        package("xml-sec-xslt", "0.2.0", None)
    ] });
    let found = Versions::of(&metadata).unwrap();
    assert_eq!(
        (found.engine.as_str(), found.core.as_str()),
        ("0.2.0", "0.3.0")
    );
    let engine_only = json!({ "packages": [package("xml-sec-xslt", "0.2.0", None)] });
    let missing = Versions::of(&engine_only).err().unwrap();
    assert_eq!(missing, "missing xml-sec manifest");
}
