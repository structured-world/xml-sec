use super::{ATTEMPTS, execute, prepare, title, version};
use crate::repo::{Run, Step};
use serde_json::json;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::ExitStatus;

/// A registry that shows the version from the `visible_from`-th lookup on.
struct Registry {
    visible_from: Option<u32>,
    /// The version it never shows.
    missing: Option<&'static str>,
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
            missing: None,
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
            { "name": "structured-signature", "version": "0.4.0" },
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
            ["xml-sec@0.3.0", "xml-sec-xades@0.1.1", "xml-sec-xslt@0.2.0"]
                .contains(&step.args[3].as_str()),
            "{:?}",
            step.args
        );
        self.lookups += 1;
        self.queried.push(step.args[3].clone());
        let visible = self.visible_from.is_some_and(|from| self.lookups >= from)
            && self.missing != Some(step.args[3].as_str());
        Ok((exit(visible), String::new()))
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
        "structured-signature-v0.3.0",
        "v0.3.0-rc.1",
        "other",
    ] {
        assert!(prepare(&mut registry, tag, || {}).is_err(), "{tag}");
    }
    assert_eq!((registry.lookups, registry.publishes), (0, 0));
}

#[test]
fn the_core_waits_for_the_engine_before_authentication() {
    // GitHub may deliver the releases out of order, and Cargo refuses to
    // publish a package whose dependency the registry does not have.
    let mut registry = Registry::new(Some(3), true);
    let mut waits = 0;
    let name = prepare(&mut registry, "v0.3.0", || waits += 1).unwrap();
    assert_eq!(name, "xml-sec");
    assert_eq!(registry.queried, ["xml-sec-xslt@0.2.0"; 3]);
    assert_eq!((waits, registry.publishes), (2, 0));
}

#[test]
fn the_adapter_waits_for_the_engine_before_it_counts_the_wait_for_the_core() {
    // The core's own release starts only after the engine is visible. With one
    // wait for both, a slow engine uses up the time the core needs.
    let slow = ATTEMPTS;
    let mut registry = Registry::new(Some(slow), true);
    let mut waits = 0;
    let name = prepare(&mut registry, "xml-sec-xades-v0.1.1", || waits += 1).unwrap();
    assert_eq!(name, "xml-sec-xades");
    let (engine, core) = registry.queried.split_at(slow as usize);
    assert!(engine.iter().all(|query| query == "xml-sec-xslt@0.2.0"));
    assert_eq!(core, ["xml-sec@0.3.0"]);
    assert_eq!((waits, registry.publishes), (slow - 1, 0));
}

#[test]
fn the_sdk_waits_for_every_package_below_it() {
    // It depends on the core and the adapter, and both on the engine.
    let mut registry = Registry::new(Some(1), true);
    let name = prepare(&mut registry, "structured-signature-v0.4.0", || {}).unwrap();
    assert_eq!(name, "structured-signature");
    assert_eq!(
        registry.queried,
        ["xml-sec-xslt@0.2.0", "xml-sec@0.3.0", "xml-sec-xades@0.1.1"]
    );
}

#[test]
fn a_release_title_names_every_version_once() {
    // The SDK has its own version, so the core's alone would hide it.
    let titled = |releases: &[(&str, &str)]| {
        let releases: Vec<_> = releases
            .iter()
            .map(|(package, version)| json!({ "package_name": package, "version": version }))
            .collect();
        title(&json!({ "number": 7, "releases": releases }).to_string())
    };
    let core = [
        ("xml-sec-xslt", "0.3.0"),
        ("xml-sec", "0.3.0"),
        ("xml-sec-xades", "0.3.0"),
    ];
    assert_eq!(titled(&core).unwrap(), "chore(release): v0.3.0");
    let sdk = ("structured-signature", "0.1.0");
    assert_eq!(
        titled(&[&core[..], &[sdk]].concat()).unwrap(),
        "chore(release): v0.3.0, structured-signature v0.1.0"
    );
    assert_eq!(
        titled(&[sdk]).unwrap(),
        "chore(release): structured-signature v0.1.0"
    );
    // Equal numbers of separate lines are still two releases.
    assert_eq!(
        titled(&[core[1], ("structured-signature", "0.3.0")]).unwrap(),
        "chore(release): v0.3.0, structured-signature v0.3.0"
    );
    assert!(titled(&[]).is_err());
    assert!(title("not a description").is_err());
}

#[test]
fn a_missing_dependency_stops_the_release() {
    // A rerun can resume after the dependency is published.
    for (tag, missing, message, lookups) in [
        (
            "v0.3.0",
            "xml-sec-xslt@0.2.0",
            "xml-sec-xslt 0.2.0 is not visible on crates.io",
            ATTEMPTS,
        ),
        // The engine is there, the core is not.
        (
            "xml-sec-xades-v0.1.1",
            "xml-sec@0.3.0",
            "xml-sec 0.3.0 is not visible on crates.io",
            1 + ATTEMPTS,
        ),
    ] {
        let mut registry = Registry::new(Some(1), true);
        registry.missing = Some(missing);
        let failure = prepare(&mut registry, tag, || {}).unwrap_err();
        assert_eq!(failure.message, message);
        assert_eq!((registry.lookups, registry.publishes), (lookups, 0));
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
