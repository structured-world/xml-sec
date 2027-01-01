use super::{
    Action, Coverage, Runner, drop_leftovers, execute, parse_env, plan, remapped_flags,
    unpacked_package,
};
use crate::repo::{Failure, Run, Step, require};
use serde_json::{Value, json};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

fn coverage(flags: &str) -> Coverage {
    Coverage {
        evidence: PathBuf::from("/evidence"),
        module: "/test/module".into(),
        flags: flags.into(),
    }
}

/// Records every call; the call whose line starts with `fail` exits 37.
#[derive(Default)]
struct Recorder {
    fail: Option<&'static str>,
    calls: Vec<String>,
    env_seen_by_tests: Vec<(String, String)>,
    written: Vec<(PathBuf, String)>,
    /// Replaces every object's export.
    export: Option<&'static str>,
}

impl Recorder {
    fn outcome(&mut self, line: String) -> ExitStatus {
        let failed = self.fail.is_some_and(|fail| line.starts_with(fail));
        self.calls.push(line);
        ExitStatus::from_raw(if failed { 37 << 8 } else { 0 })
    }
}

fn line(step: &Step) -> String {
    format!("{} {}", step.program, step.args.join(" "))
}

impl Run for Recorder {
    fn status(&mut self, step: &Step) -> Result<ExitStatus, String> {
        Ok(self.outcome(line(step)))
    }

    fn stdout(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        let status = self.outcome(line(step));
        let listing = if step.args.first().is_some_and(|arg| arg == "metadata") {
            "{\"packages\":[]}"
        } else {
            "CARGO_LLVM_COV=1\nLLVM_PROFILE_FILE='/target/x-%p.profraw'\n"
        };
        Ok((status, listing.into()))
    }

    fn combined(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        let status = self.outcome(line(step));
        Ok((
            status,
            "     Running `/bin/llvm-cov report -instr-profile=/t/p.profdata \
             -object test-binary -object c-library -object plain-binary \
             -ignore-filename-regex '^/deps'`\n"
                .into(),
        ))
    }
}

impl Runner for Recorder {
    fn token_tests(
        &mut self,
        module: &str,
        args: &[String],
        env: &[(String, String)],
    ) -> Result<(), Failure> {
        let status = self.outcome(format!("tokens {module} {}", args.join(" ")));
        self.env_seen_by_tests = env.to_vec();
        require(status)
    }

    fn create_dir(&mut self, path: &Path) -> Result<(), String> {
        self.calls.push(format!("mkdir {}", path.display()));
        Ok(())
    }

    fn drop_leftovers(&mut self, metadata: &Value) -> Result<(), String> {
        self.calls.push(format!("drop leftovers of {metadata}"));
        Ok(())
    }

    fn check_report(&mut self, path: &Path) -> Result<Value, String> {
        self.calls.push(format!("check {}", path.display()));
        Ok(json!({ "sources": 1 }))
    }

    fn physical(&self, name: &str) -> Result<String, String> {
        Ok(name.to_owned())
    }

    fn separated(&mut self, step: &Step) -> Result<(ExitStatus, String, String), String> {
        let status = self.outcome(line(step));
        let object = step.args.last().map_or("", String::as_str);
        // The object named second executed line 2, each executes line 1, and
        // the third was built without instrumentation.
        let (code, lcov, diagnostics) = match (self.export, object) {
            (_, "plain-binary") => (1, "", "error: 'plain-binary': no coverage data found\n"),
            (Some(export), _) => (0, export, ""),
            (None, "c-library") => (
                0,
                "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,4\nend_of_record\n",
                "",
            ),
            (None, _) => (
                0,
                "SF:/repo/src/lib.rs\nDA:1,3\nDA:2,0\nend_of_record\n",
                "",
            ),
        };
        let status = if status.success() {
            ExitStatus::from_raw(code << 8)
        } else {
            status
        };
        Ok((status, lcov.into(), diagnostics.into()))
    }

    fn write(&mut self, path: &Path, text: &str) -> Result<(), String> {
        self.calls.push(format!("write {}", path.display()));
        self.written.push((path.to_path_buf(), text.to_owned()));
        Ok(())
    }

    fn unpacked(&mut self, target: &Path, name: &str) -> Result<PathBuf, String> {
        Ok(target.join(format!("package/{name}-1.2.3")))
    }

    fn stage_engine(&mut self, directory: &Path) -> Result<(), String> {
        self.calls
            .push(format!("stage engine {}", directory.display()));
        Ok(())
    }

    fn applications(
        &mut self,
        out: &Path,
        target: &Path,
        local: &crate::xslt_consumer::Local<'_>,
    ) -> Result<(), Failure> {
        let status = self.outcome(format!(
            "applications {} {} {} {}",
            out.display(),
            target.display(),
            local.engine.display(),
            local.core.display()
        ));
        require(status)
    }
}

fn index(calls: &[String], prefix: &str) -> usize {
    calls
        .iter()
        .position(|call| call.starts_with(prefix))
        .unwrap_or_else(|| panic!("{prefix} in {calls:?}"))
}

#[test]
fn the_runner_preserves_every_source_and_merges_every_object_for_the_85_percent_gate() {
    // No package exclusion or tolerated test failure can manufacture coverage.
    let flags = remapped_flags(None, Some("-Dwarnings"), Path::new("/repo"));
    let coverage = coverage(&flags);
    let actions = plan("all", Some(&coverage)).unwrap();
    let mut recorder = Recorder::default();
    execute(&actions, Some(&coverage), &mut recorder).unwrap();
    let calls = &recorder.calls;
    for expected in [
        "cargo deny --all-features --config deny.toml check advisories sources licenses",
        "cargo deny --manifest-path fuzz/Cargo.toml --all-features --config deny.toml check advisories sources licenses",
        "cargo clippy --workspace --lib --all-features -- -D warnings -D unsafe_code",
        "tokens /test/module --workspace --all-features",
        "cargo llvm-cov report --package * --json --summary-only --output-path /evidence/coverage-llvm.json -v",
        "/bin/llvm-cov export -format=lcov -skip-functions -instr-profile=/t/p.profdata -ignore-filename-regex=^/deps -object test-binary",
        "/bin/llvm-cov export -format=lcov -skip-functions -instr-profile=/t/p.profdata -ignore-filename-regex=^/deps -object c-library",
    ] {
        index(calls, expected);
    }
    // Line 2 ran only in the second object: the merged report counts it, and
    // the LLVM report is checked before the objects are exported.
    let written = |name: &str| {
        recorder
            .written
            .iter()
            .find(|(path, _)| path == &PathBuf::from("/evidence").join(name))
            .map_or_else(|| panic!("{name} written"), |(_, text)| text.clone())
    };
    let summary: Value = serde_json::from_str(&written("coverage.json")).unwrap();
    assert_eq!(summary["objects"], 3);
    assert_eq!(summary["objects_without_data"], json!(["plain-binary"]));
    assert_eq!(
        (summary["count"].as_u64(), summary["covered"].as_u64()),
        (Some(2), Some(2))
    );
    assert!(written("coverage.lcov").contains("DA:2,4"));
    assert!(
        index(calls, "check /evidence/coverage-llvm.json") < index(calls, "/bin/llvm-cov export")
    );
    assert!(
        index(calls, "rustup component add llvm-tools-preview")
            < index(calls, "cargo llvm-cov show-env")
    );
    assert!(index(calls, "mkdir /evidence") < index(calls, "rustup"));
    // The instrumented build starts without what an earlier graph left.
    assert!(index(calls, "drop leftovers of {\"packages\":[]}") < index(calls, "tokens"));
    // The libxmlsec1-compatible library is exercised by its C programs, which
    // run against the instrumented build before the report merges profiles.
    let capi = index(
        calls,
        "cargo run --quiet -p xml-sec-tools -- capi --xmlsec1",
    );
    assert!(index(calls, "tokens /test/module --workspace --all-features") < capi);
    assert!(capi < index(calls, "cargo llvm-cov report --package *"));
    assert!(!calls.iter().any(|call| {
        ["--exclude", "--ignore", "--filter"]
            .iter()
            .any(|flag| call.contains(flag))
    }));
    // The instrumented tests see both the remapped flags and the listed environment.
    let env = &recorder.env_seen_by_tests;
    assert!(env.contains(&("CARGO_ENCODED_RUSTFLAGS".into(), flags.clone())));
    assert!(env.contains(&("LLVM_PROFILE_FILE".into(), "/target/x-%p.profraw".into())));
    assert!(flags.starts_with("-Dwarnings\x1f"));
    for name in ["xml-sec-xslt", "xml-sec-xml-input"] {
        assert!(flags.contains(name), "{name}");
    }
    assert!(flags.contains("--remap-path-prefix=/repo/crates/xml-sec-xslt/../..=/repo"));
    let encoded = "-C\x1flink-arg=one two";
    assert!(
        remapped_flags(Some(encoded), Some("-Dwarnings"), Path::new("/repo"))
            .starts_with(&format!("{encoded}\x1f"))
    );
    assert!(remapped_flags(Some(""), Some("-A b"), Path::new("/repo")).starts_with("-A\x1fb\x1f"));
}

#[test]
fn merged_coverage_below_the_minimum_fails_after_writing_its_evidence() {
    // 5 of 6 lines is 83 percent: refused, with the evidence kept.
    let coverage = coverage("");
    let actions = plan("coverage", Some(&coverage)).unwrap();
    let mut recorder = Recorder {
        export: Some("SF:/repo/src/lib.rs\nDA:1,1\nDA:2,1\nDA:3,1\nDA:4,1\nDA:5,1\nDA:6,0\n"),
        ..Recorder::default()
    };
    let failure = execute(&actions, Some(&coverage), &mut recorder).unwrap_err();
    assert!(failure.message.contains("below 85%"), "{}", failure.message);
    assert!(
        recorder
            .written
            .iter()
            .any(|(path, _)| path.ends_with("coverage.lcov"))
    );
    // Exactly the minimum passes.
    let mut recorder = Recorder {
        export: Some(
            "SF:/repo/src/lib.rs\nDA:1,1\nDA:2,1\nDA:3,1\nDA:4,1\nDA:5,1\nDA:6,1\nDA:7,1\nDA:8,1\n\
             DA:9,1\nDA:10,1\nDA:11,1\nDA:12,1\nDA:13,1\nDA:14,1\nDA:15,1\nDA:16,1\nDA:17,1\n\
             DA:18,0\nDA:19,0\nDA:20,0\n",
        ),
        ..Recorder::default()
    };
    execute(&actions, Some(&coverage), &mut recorder).unwrap();
}

#[test]
fn a_failed_export_of_an_instrumented_object_fails_the_gate() {
    // Only an object without coverage data is passed over; any other llvm-cov
    // failure stops qualification with its status.
    let coverage = coverage("");
    let actions = plan("coverage", Some(&coverage)).unwrap();
    let mut recorder = Recorder {
        fail: Some(
            "/bin/llvm-cov export -format=lcov -skip-functions -instr-profile=/t/p.profdata -ignore-filename-regex=^/deps -object c-library",
        ),
        ..Recorder::default()
    };
    let failure = execute(&actions, Some(&coverage), &mut recorder).unwrap_err();
    assert_eq!(failure.code, 37);
    assert!(
        !recorder
            .written
            .iter()
            .any(|(path, _)| path.ends_with("coverage.json"))
    );
}

#[test]
fn the_package_phase_tests_the_archive_rather_than_the_workspace() {
    // Workspace tests cannot notice a target that needs a file outside the
    // archive, so the tests must run from the unpacked packages: the core's,
    // then the XAdES adapter's against that unpacked core rather than a
    // published one. The XSLT engine of every build is the staged one: the
    // published engine is older than this core.
    let inputs = coverage("");
    let actions = plan("package", Some(&inputs)).unwrap();
    let mut recorder = Recorder::default();
    execute(&actions, Some(&inputs), &mut recorder).unwrap();
    assert_eq!(
        recorder.calls,
        [
            "stage engine /evidence/engine",
            "cargo package -p xml-sec -p xml-sec-xades --all-features --target-dir /evidence --config patch.crates-io.xml-sec-xslt.path=\"/evidence/engine\"",
            "tokens /test/module --workspace --manifest-path /evidence/package/xml-sec-1.2.3/Cargo.toml --all-features --target-dir /evidence --config patch.crates-io.xml-sec-xslt.path=\"/evidence/engine\"",
            // The adapter has no token tests, so its tests run without the
            // token runner's feature and target.
            "cargo nextest run --manifest-path /evidence/package/xml-sec-xades-1.2.3/Cargo.toml --all-features --target-dir /evidence --config patch.crates-io.xml-sec.path=\"/evidence/package/xml-sec-1.2.3\" --config patch.crates-io.xml-sec-xslt.path=\"/evidence/engine\"",
            "mkdir /evidence/applications",
            "applications /evidence/applications /evidence /evidence/engine /evidence/package/xml-sec-1.2.3",
        ]
    );
}

#[test]
fn the_package_phase_refuses_a_missing_directory_and_stops_on_failure() {
    // A failed package must not fall through to tests of an older unpacked copy.
    assert!(plan("package", None).is_err());
    let inputs = coverage("");
    let actions = plan("package", Some(&inputs)).unwrap();
    for (fail, calls) in [
        ("cargo package", 2),
        ("tokens", 3),
        ("cargo nextest", 4),
        ("applications", 6),
    ] {
        let mut recorder = Recorder {
            fail: Some(fail),
            ..Recorder::default()
        };
        let failure = execute(&actions, Some(&inputs), &mut recorder).unwrap_err();
        assert_eq!(failure.code, 37, "{fail}");
        assert_eq!(recorder.calls.len(), calls, "{fail}");
    }
}

#[test]
fn unpacked_package_is_the_single_directory_named_for_the_crate() {
    // The compressed archive beside the directory shares its name prefix, and
    // so does another package whose name extends this one's.
    let root = tempfile::tempdir().unwrap();
    assert!(unpacked_package(root.path(), "xml-sec").is_err());
    let package = root.path().join("package");
    std::fs::create_dir(&package).unwrap();
    std::fs::write(package.join("xml-sec-1.2.3.crate"), "").unwrap();
    assert!(unpacked_package(root.path(), "xml-sec").is_err());
    std::fs::create_dir(package.join("xml-sec-1.2.3")).unwrap();
    std::fs::create_dir(package.join("xml-sec-xades-0.1.0")).unwrap();
    // `cargo package` keeps its own scratch registry beside the unpacked crate.
    std::fs::create_dir(package.join("tmp-registry")).unwrap();
    assert_eq!(
        unpacked_package(root.path(), "xml-sec").unwrap(),
        package.join("xml-sec-1.2.3")
    );
    assert_eq!(
        unpacked_package(root.path(), "xml-sec-xades").unwrap(),
        package.join("xml-sec-xades-0.1.0")
    );
    std::fs::create_dir(package.join("xml-sec-1.2.2")).unwrap();
    assert!(unpacked_package(root.path(), "xml-sec").is_err());
}

#[test]
fn the_build_of_a_package_that_left_the_graph_is_removed() {
    // A restored dependency cache brings back the test binaries of a package
    // that was renamed or removed. The report then asks for its sources.
    let root = tempfile::tempdir().unwrap();
    // The last name only looks like one with the hash of a build.
    let alike = "alike-0123456789abcdef";
    let packages = json!([{ "name": "kept" }, { "name": "kept-too" }, { "name": alike }]);
    let metadata = json!({ "packages": packages, "target_directory": root.path() });
    // A target without a build has nothing to remove.
    drop_leftovers(&metadata).unwrap();
    let build = root.path().join("debug/build");
    for package in ["kept", "kept-too", "kept-sdk", alike] {
        std::fs::create_dir_all(build.join(package).join("0123/out")).unwrap();
    }
    drop_leftovers(&metadata).unwrap();
    let mut left: Vec<_> = std::fs::read_dir(&build)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, [alike, "kept", "kept-too"]);

    // Older cargo names a directory for each build of a package instead.
    let hashed = tempfile::tempdir().unwrap();
    let builds = ["kept-0123456789abcdef", "kept-sdk-0123456789abcdef"]
        .map(|name| hashed.path().join("debug/build").join(name));
    for directory in &builds {
        std::fs::create_dir_all(directory).unwrap();
    }
    drop_leftovers(&json!({ "packages": packages, "target_directory": hashed.path() })).unwrap();
    assert_eq!(builds.map(|directory| directory.exists()), [true, false]);

    // Intermediate output may have a directory of its own.
    let apart = tempfile::tempdir().unwrap();
    let old = apart.path().join("debug/build/kept-sdk");
    std::fs::create_dir_all(&old).unwrap();
    let metadata = json!({
        "packages": packages,
        "target_directory": root.path(),
        "build_directory": apart.path(),
    });
    drop_leftovers(&metadata).unwrap();
    assert!(!old.exists());
    // Without a package list every build would look left over.
    assert!(drop_leftovers(&json!({ "target_directory": root.path() })).is_err());
    assert!(build.join("kept").exists());
}

#[test]
fn every_failed_gate_stops_qualification_with_the_original_exit_status() {
    // A report or later command must never mask setup, safety or test failure.
    let coverage = coverage("");
    let actions = plan("all", Some(&coverage)).unwrap();
    for gate in [
        "cargo deny",
        "cargo clippy",
        "rustup",
        "cargo llvm-cov clean",
        "cargo metadata",
        "cargo llvm-cov show-env",
        "tokens",
        "cargo llvm-cov report",
    ] {
        let mut recorder = Recorder {
            fail: Some(gate),
            ..Recorder::default()
        };
        assert_eq!(
            execute(&actions, Some(&coverage), &mut recorder)
                .unwrap_err()
                .code,
            37,
            "{gate}"
        );
        assert!(
            !recorder.calls.iter().any(|call| call.contains("export")),
            "{gate}"
        );
        assert_eq!(
            recorder
                .calls
                .iter()
                .filter(|call| call.starts_with(gate))
                .count(),
            1,
            "{gate}"
        );
    }
}

#[test]
fn unknown_phases_and_missing_coverage_inputs_fail_without_invoking_cargo() {
    // A typo must not silently skip a required gate, and coverage cannot run
    // without its evidence directory and an isolated token module.
    assert_eq!(plan("typo", None).unwrap_err().code, 2);
    assert!(plan("coverage", None).is_err());
    assert!(plan("all", None).is_err());
    assert_eq!(plan("dependencies", None).unwrap().len(), 2);
    assert_eq!(
        plan("safety", None).unwrap(),
        [Action::Run(Step::new(
            "safety",
            "cargo",
            &[
                "clippy",
                "--workspace",
                "--lib",
                "--all-features",
                "--",
                "-D",
                "warnings",
                "-D",
                "unsafe_code"
            ],
        ))]
    );
}

#[test]
fn the_coverage_environment_listing_is_read_with_shell_quoting() {
    // The listing is shell syntax; values with spaces or quotes must survive.
    assert_eq!(
        parse_env("A=1\nB='x y'\nC='it'\\''s'\nD=a\\ b\n\n").unwrap(),
        [
            ("A".to_owned(), "1".to_owned()),
            ("B".to_owned(), "x y".to_owned()),
            ("C".to_owned(), "it's".to_owned()),
            ("D".to_owned(), "a b".to_owned()),
        ]
    );
    for invalid in ["A='open", "A=$HOME", "A=\"x\"", "no assignment", "A=\\"] {
        assert!(parse_env(invalid).is_err(), "{invalid}");
    }
}
