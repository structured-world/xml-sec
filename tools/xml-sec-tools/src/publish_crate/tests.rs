use super::{ATTEMPTS, execute, prepare, version};
use crate::repo::{Run, Step};
use serde_json::json;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::ExitStatus;

/// A registry that shows the version from the `visible_from`-th lookup on.
struct Registry {
    visible_from: Option<u32>,
    publish_succeeds: bool,
    lookups: u32,
    /// The package versions looked up, in order.
    queried: Vec<String>,
    publishes: u32,
}

impl Registry {
    fn new(visible_from: Option<u32>, publish_succeeds: bool) -> Self {
        Self {
            visible_from,
            publish_succeeds,
            lookups: 0,
            queried: Vec::new(),
            publishes: 0,
        }
    }
}

fn exit(success: bool) -> ExitStatus {
    ExitStatus::from_raw(if success { 0 } else { 101 << 8 })
}

impl Run for Registry {
    fn status(&mut self, step: &Step) -> Result<ExitStatus, String> {
        // The engine is uploaded from its staged package; the workspace crate
        // of that name lacks the library.
        match step.directory.as_deref() {
            None => assert_eq!(step.args, ["publish", "-p", "xml-sec"]),
            Some(directory) => {
                assert_eq!(directory, Path::new("/staged"));
                assert_eq!(step.args, ["publish"]);
            }
        }
        self.publishes += 1;
        Ok(exit(self.publish_succeeds))
    }

    fn stdout(&mut self, _: &Step) -> Result<(ExitStatus, String), String> {
        let metadata = json!({ "packages": [
            { "name": "xml-sec", "version": "0.3.0" },
            { "name": "xml-sec-xades", "version": "0.1.1" },
            { "name": "xml-sec-xslt", "version": "0.2.0" }
        ] });
        Ok((exit(true), metadata.to_string()))
    }

    fn combined(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        // The lookup names the registry, so the workspace copy cannot answer it.
        assert_eq!(step.args[..3], ["info", "--registry", "crates-io"]);
        assert!(
            ["xml-sec@0.3.0", "xml-sec-xslt@0.2.0"].contains(&step.args[3].as_str()),
            "{:?}",
            step.args
        );
        self.lookups += 1;
        self.queried.push(step.args[3].clone());
        Ok((
            exit(self.visible_from.is_some_and(|from| self.lookups >= from)),
            String::new(),
        ))
    }
}

#[test]
fn release_tags_select_only_the_matching_manifest() {
    // Independent versions must not route an adapter tag to the core or vice versa.
    // The engine depends on no other package here, so it waits for none.
    let mut registry = Registry::new(None, true);
    let engine = prepare(&mut registry, "xml-sec-xslt-v0.2.0", || {}).unwrap();
    assert_eq!(engine, "xml-sec-xslt");
    for tag in [
        "v0.1.1",
        "xml-sec-xades-v0.3.0",
        "xml-sec-xslt-v0.3.0",
        "v0.3.0-rc.1",
        "other",
    ] {
        assert!(prepare(&mut registry, tag, || {}).is_err(), "{tag}");
    }
    assert_eq!((registry.lookups, registry.publishes), (0, 0));
}

/// Each package that depends on another of this project: its tag, its name and
/// the version it waits for.
const DEPENDENTS: [(&str, &str, &str); 2] = [
    ("v0.3.0", "xml-sec", "xml-sec-xslt@0.2.0"),
    ("xml-sec-xades-v0.1.1", "xml-sec-xades", "xml-sec@0.3.0"),
];

#[test]
fn a_dependent_waits_for_its_dependency_before_authentication() {
    // GitHub may deliver the releases out of order, and Cargo refuses to
    // publish a package whose dependency the registry does not have.
    for (tag, package, dependency) in DEPENDENTS {
        let mut registry = Registry::new(Some(3), true);
        let mut waits = 0;
        let name = prepare(&mut registry, tag, || waits += 1).unwrap();
        assert_eq!(name, package);
        assert_eq!(registry.queried, [dependency; 3]);
        assert_eq!((waits, registry.publishes), (2, 0));
    }
}

#[test]
fn a_missing_dependency_stops_the_release() {
    // A rerun can resume after the dependency is published.
    for (tag, _, dependency) in DEPENDENTS {
        let mut registry = Registry::new(None, true);
        let failure = prepare(&mut registry, tag, || {}).unwrap_err();
        let expected = format!(
            "{} is not visible on crates.io",
            dependency.replace('@', " ")
        );
        assert_eq!(failure.message, expected);
        assert_eq!((registry.lookups, registry.publishes), (ATTEMPTS, 0));
    }
}

#[test]
fn an_already_published_version_is_never_uploaded_again() {
    // A rerun of the release after a successful upload does nothing.
    let mut registry = Registry::new(Some(1), true);
    execute(&mut registry, "xml-sec", None, || {}).unwrap();
    assert_eq!(registry.publishes, 0);
}

#[test]
fn a_publish_succeeds_once_the_index_shows_it() {
    // Visibility, not the command alone, completes the release.
    let mut registry = Registry::new(Some(4), true);
    let mut waits = 0;
    execute(&mut registry, "xml-sec", None, || waits += 1).unwrap();
    assert_eq!((registry.publishes, waits), (1, 2));
}

#[test]
fn the_engine_is_uploaded_from_its_staged_package() {
    // The registry stand-in accepts only `cargo publish` in that directory.
    let mut registry = Registry::new(Some(2), true);
    let staged = Some(Path::new("/staged"));
    execute(&mut registry, "xml-sec-xslt", staged, || {}).unwrap();
    assert_eq!(registry.publishes, 1);
}

#[test]
fn a_failed_command_with_an_accepted_upload_still_succeeds() {
    // crates.io may accept the upload before Cargo's index wait times out.
    let mut registry = Registry::new(Some(2), false);
    execute(&mut registry, "xml-sec", None, || {}).unwrap();
    assert_eq!(registry.publishes, 1);
}

#[test]
fn a_version_that_never_appears_fails_after_every_attempt() {
    // A real publish failure is reported, not mistaken for a slow index.
    let mut registry = Registry::new(None, true);
    let mut waits = 0;
    let failure = execute(&mut registry, "xml-sec", None, || waits += 1).unwrap_err();
    assert_eq!(failure.message, "xml-sec 0.3.0 was not published");
    assert_eq!(waits, ATTEMPTS);
}

#[test]
fn only_a_workspace_package_has_a_version() {
    // An unknown name stops before any registry lookup.
    let metadata = json!({ "packages": [{ "name": "xml-sec", "version": "0.3.0" }] });
    assert_eq!(version(&metadata, "xml-sec").as_deref(), Some("0.3.0"));
    assert_eq!(version(&metadata, "xml-sec-cli"), None);
    let mut registry = Registry::new(Some(1), true);
    let failure = execute(&mut registry, "xml-sec-cli", None, || {}).unwrap_err();
    assert_eq!(
        failure.message,
        "workspace package xml-sec-cli was not found"
    );
    assert_eq!(registry.lookups, 0);
}
