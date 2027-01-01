//! `hardening [all|dependencies|safety|coverage|package] [DIR]`: dependency
//! policy, native safety, canonical line coverage and the packaged crate's own
//! tests. `DIR` receives the evidence or the package build and lies outside the
//! repository, because a package unpacked inside it would join its workspace.

use crate::repo::{Failure, Run, Step, System, require};
use crate::xslt_consumer::{self, patch};
use crate::xslt_package;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

#[cfg(test)]
mod tests;

/// Directories through which one physical source is compiled both embedded
/// and standalone.
const SOURCE_ALIASES: [&str; 2] = [
    "crates/xml-sec-xslt/../..",
    "crates/xml-sec-xml-input/src/../../..",
];

/// One step of the qualification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    /// A process that must succeed.
    Run(Step),
    /// Creates the evidence directory, which must be new; later steps see the
    /// remapped compiler flags.
    CreateEvidence,
    /// Removes the builds of packages that the step, `cargo metadata`, does
    /// not list (see [`drop_leftovers`]).
    DropLeftovers(Step),
    /// A process whose `KEY=value` stdout extends the environment of later steps.
    ShowEnv(Step),
    /// The token-backed workspace tests under the instrumented build.
    TokenTests(Vec<String>),
    /// Writes the XSLT engine's package, which the packages under test depend
    /// on, to this directory.
    StageEngine(PathBuf),
    /// Every test of the unpacked packages, token-backed ones included, and
    /// the applications that use the XSLT engine with and without the core.
    PackagedTests,
    /// Runs the step, cargo-llvm-cov's verbose JSON report, validates that
    /// report, then exports each object it names on its own and enforces
    /// [`LINE_MINIMUM`] on their merged lines (see [`crate::coverage::union`]).
    MergedReport(Step),
    /// A process whose stdout becomes the named evidence file.
    Record(Step, &'static str),
}

/// Inputs of a coverage run that the caller must state explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Coverage {
    pub(crate) evidence: PathBuf,
    pub(crate) module: String,
    /// `CARGO_ENCODED_RUSTFLAGS` for the instrumented build.
    pub(crate) flags: String,
}

/// Compiler flags with every source alias remapped to the physical root.
/// Remapping before instrumentation makes LLVM merge the executions instead
/// of a postprocessor choosing the better of two percentages.
pub(crate) fn remapped_flags(encoded: Option<&str>, plain: Option<&str>, root: &Path) -> String {
    let mut flags: Vec<String> = match (encoded, plain) {
        (Some(encoded), _) if !encoded.is_empty() => vec![encoded.to_owned()],
        (_, Some(plain)) => plain.split_whitespace().map(String::from).collect(),
        _ => Vec::new(),
    };
    let root = root.display();
    flags.extend(
        SOURCE_ALIASES
            .iter()
            .map(|alias| format!("--remap-path-prefix={root}/{alias}={root}")),
    );
    flags.join("\x1f")
}

/// The `XAdES` adapter, published from the workspace beside the core.
const ADAPTER: &str = "xml-sec-xades";

/// The required line coverage, in percent.
pub(crate) const LINE_MINIMUM: u64 = 85;

/// The raw LLVM report over all objects at once, kept as evidence.
const LLVM_REPORT: &str = "coverage-llvm.json";

fn cargo(label: &str, args: &[&str]) -> Step {
    Step::new(label, "cargo", args)
}

/// Where the package phase stages the XSLT engine below its build directory.
fn staged_engine(target: &Path) -> PathBuf {
    target.join("engine")
}

/// Plans `phase`;`coverage` is required exactly when the phase includes it.
pub(crate) fn plan(phase: &str, coverage: Option<&Coverage>) -> Result<Vec<Action>, Failure> {
    let (dependencies, safety, measure) = match phase {
        "all" => (true, true, true),
        "dependencies" => (true, false, false),
        "safety" => (false, true, false),
        "coverage" => (false, false, true),
        "package" => {
            let inputs = coverage.ok_or("pass a package build directory and PKCS11_MODULE")?;
            let target = inputs.evidence.display().to_string();
            let engine = staged_engine(&inputs.evidence);
            let patch = patch(xslt_package::PACKAGE, &engine);
            return Ok(vec![
                // Cargo cannot package the engine from the workspace. Its
                // staged package replaces the published engine, which may
                // lack what this core needs.
                Action::StageEngine(engine),
                // Packaged together, the adapter's archive is verified against
                // the core's rather than a published core.
                Action::Run(cargo(
                    "package",
                    &[
                        "package",
                        "-p",
                        "xml-sec",
                        "-p",
                        ADAPTER,
                        "--all-features",
                        "--target-dir",
                        &target,
                        "--config",
                        &patch,
                    ],
                )),
                Action::PackagedTests,
            ]);
        }
        _ => {
            return Err(Failure {
                code: 2,
                message: format!("unknown hardening phase: {phase}"),
            });
        }
    };
    let mut actions = Vec::new();
    if dependencies {
        actions.push(Action::Run(cargo(
            "deny",
            &[
                "deny",
                "--all-features",
                "--config",
                "deny.toml",
                "check",
                "advisories",
                "sources",
                "licenses",
            ],
        )));
        actions.push(Action::Run(cargo(
            "deny fuzz",
            &[
                "deny",
                "--manifest-path",
                "fuzz/Cargo.toml",
                "--all-features",
                "--config",
                "deny.toml",
                "check",
                "advisories",
                "sources",
                "licenses",
            ],
        )));
    }
    if safety {
        // Diagnostic allocator probes in tests and benches are not native library code.
        actions.push(Action::Run(cargo(
            "safety",
            &[
                "clippy",
                "--workspace",
                "--lib",
                "--all-features",
                "--",
                "-D",
                "warnings",
                "-D",
                "unsafe_code",
            ],
        )));
    }
    if measure {
        let coverage = coverage
            .ok_or("pass a new coverage evidence directory outside target and PKCS11_MODULE")?;
        actions.extend(coverage_actions(coverage));
    }
    Ok(actions)
}

fn coverage_actions(coverage: &Coverage) -> [Action; 10] {
    let llvm_report = coverage.evidence.join(LLVM_REPORT).display().to_string();
    [
        Action::CreateEvidence,
        // Keep first-install rustup output separate from the environment listing.
        Action::Run(Step::new(
            "llvm tools",
            "rustup",
            &["component", "add", "llvm-tools-preview"],
        )),
        Action::Run(cargo(
            "coverage clean",
            &["llvm-cov", "clean", "--workspace"],
        )),
        // That removes the builds of the current members only.
        Action::DropLeftovers(cargo(
            "package graph",
            &["metadata", "--format-version", "1", "--all-features"],
        )),
        Action::ShowEnv(cargo("coverage environment", &["llvm-cov", "show-env"])),
        Action::TokenTests(vec!["--workspace".into(), "--all-features".into()]),
        // The libxmlsec1-compatible library is exercised by C programs: they
        // link the instrumented library and write their profiles beside the
        // tests', against the oracle under XMLSEC1_PREFIX.
        Action::Run(cargo(
            "coverage C ABI",
            &[
                "run",
                "--quiet",
                "-p",
                "xml-sec-tools",
                "--",
                "capi",
                "--xmlsec1",
            ],
        )),
        // The report consumes the completed instrumented build. Every package
        // is selected explicitly: the default covers only the root package.
        // Verbose output names the objects, profile and source filter the
        // merged report reuses.
        Action::MergedReport(cargo(
            "coverage report",
            &[
                "llvm-cov",
                "report",
                "--package",
                "*",
                "--json",
                "--summary-only",
                "--output-path",
                &llvm_report,
                "-v",
            ],
        )),
        Action::Record(
            Step::new("revision", "git", &["rev-parse", "HEAD"]),
            "revision.txt",
        ),
        Action::Record(Step::new("toolchain", "rustc", &["-Vv"]), "toolchain.txt"),
    ]
}

/// Parses `KEY=value` lines whose values use POSIX shell quoting.
pub(crate) fn parse_env(listing: &str) -> Result<Vec<(String, String)>, String> {
    let mut env = Vec::new();
    for line in listing.lines().filter(|line| !line.is_empty()) {
        let (key, quoted) = line
            .split_once('=')
            .ok_or_else(|| format!("unexpected environment line: {line}"))?;
        let mut value = String::new();
        let mut chars = quoted.chars();
        while let Some(c) = chars.next() {
            match c {
                '\'' => loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => value.push(c),
                        None => return Err(format!("unterminated quote: {line}")),
                    }
                },
                '\\' => value.push(
                    chars
                        .next()
                        .ok_or_else(|| format!("dangling escape: {line}"))?,
                ),
                '"' | '$' | '`' => return Err(format!("unsupported shell syntax: {line}")),
                c => value.push(c),
            }
        }
        env.push((key.to_owned(), value));
    }
    Ok(env)
}

/// The coverage-specific effects; tests substitute a recorder.
pub(crate) trait Runner: Run {
    fn token_tests(
        &mut self,
        module: &str,
        args: &[String],
        env: &[(String, String)],
    ) -> Result<(), Failure>;
    fn create_dir(&mut self, path: &Path) -> Result<(), String>;
    fn drop_leftovers(&mut self, metadata: &Value) -> Result<(), String>;
    fn check_report(&mut self, path: &Path) -> Result<Value, String>;
    /// The physical path of a coverage source.
    fn physical(&self, name: &str) -> Result<String, String>;
    /// Runs with stdout and stderr captured apart: an LCOV export on stdout
    /// must not interleave with diagnostics.
    fn separated(&mut self, step: &Step) -> Result<(ExitStatus, String, String), String>;
    fn write(&mut self, path: &Path, text: &str) -> Result<(), String>;
    fn unpacked(&mut self, target: &Path, name: &str) -> Result<PathBuf, String>;
    fn stage_engine(&mut self, directory: &Path) -> Result<(), String>;
    /// Runs the applications of [`xslt_consumer`] in `out` over `local`
    /// packages, building in `target`.
    fn applications(
        &mut self,
        out: &Path,
        target: &Path,
        local: &xslt_consumer::Local<'_>,
    ) -> Result<(), Failure>;
}

/// The directory `cargo package` unpacked under `target` for the package
/// `name`: `name-` and its version, which starts with a digit, so another
/// package whose name extends this one's is not taken for it. A second match
/// means a stale build rather than this package.
pub(crate) fn unpacked_package(target: &Path, name: &str) -> Result<PathBuf, String> {
    let root = target.join("package");
    let entries =
        std::fs::read_dir(&root).map_err(|error| format!("read {}: {error}", root.display()))?;
    let prefix = format!("{name}-");
    let mut found = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|error| format!("read {}: {error}", root.display()))?
            .path();
        let named = path.file_name().is_some_and(|file| {
            file.to_string_lossy()
                .strip_prefix(&prefix)
                .is_some_and(|version| version.starts_with(|c: char| c.is_ascii_digit()))
        });
        if named && path.is_dir() {
            found.push(path);
        }
    }
    match found.as_slice() {
        [package] => Ok(package.clone()),
        _ => Err(format!(
            "expected one unpacked package in {}, found {}",
            root.display(),
            found.len()
        )),
    }
}

/// Removes from the debug build directory of `metadata`, the output of `cargo
/// metadata`, the builds of packages it does not list. A target directory
/// restored from a cache keeps those of a package that was renamed or removed,
/// and the coverage report would measure their test binaries against sources
/// that are gone.
fn drop_leftovers(metadata: &Value) -> Result<(), String> {
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata lists no packages")?;
    let target = metadata["build_directory"]
        .as_str()
        .or_else(|| metadata["target_directory"].as_str())
        .ok_or("cargo metadata names no target directory")?;
    // One directory for each package, under its name. Older cargo has one for
    // each build, with the hash of that build after the name.
    let build = Path::new(target).join("debug").join("build");
    let failed = |error| format!("clean {}: {error}", build.display());
    let entries = match std::fs::read_dir(&build) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(failed(error)),
    };
    for entry in entries {
        let entry = entry.map_err(failed)?;
        let directory = entry.file_name();
        let directory = directory.to_string_lossy();
        let package = match directory.rsplit_once('-') {
            Some((package, hash))
                if hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
            {
                package
            }
            _ => &*directory,
        };
        let listed = packages
            .iter()
            .any(|known| known["name"].as_str() == Some(package));
        if !listed && entry.file_type().map_err(failed)?.is_dir() {
            println!("remove the build left by {directory}");
            std::fs::remove_dir_all(entry.path()).map_err(failed)?;
        }
    }
    Ok(())
}

impl Runner for System {
    fn token_tests(
        &mut self,
        module: &str,
        args: &[String],
        env: &[(String, String)],
    ) -> Result<(), Failure> {
        crate::pkcs11::run_tests(module, args, env)
    }

    fn create_dir(&mut self, path: &Path) -> Result<(), String> {
        std::fs::create_dir(path).map_err(|error| format!("create {}: {error}", path.display()))
    }

    fn drop_leftovers(&mut self, metadata: &Value) -> Result<(), String> {
        drop_leftovers(metadata)
    }

    fn check_report(&mut self, path: &Path) -> Result<Value, String> {
        crate::coverage::check_file(path)
    }

    fn physical(&self, name: &str) -> Result<String, String> {
        crate::coverage::physical(name)
    }

    fn separated(&mut self, step: &Step) -> Result<(ExitStatus, String, String), String> {
        let output = crate::repo::command(step)
            .output()
            .map_err(|error| format!("{}: {error}", step.label))?;
        Ok((
            output.status,
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }

    fn write(&mut self, path: &Path, text: &str) -> Result<(), String> {
        std::fs::write(path, text).map_err(|error| format!("write {}: {error}", path.display()))
    }

    fn unpacked(&mut self, target: &Path, name: &str) -> Result<PathBuf, String> {
        unpacked_package(target, name)
    }

    fn stage_engine(&mut self, directory: &Path) -> Result<(), String> {
        xslt_package::stage(&crate::repo::root(), directory)
    }

    fn applications(
        &mut self,
        out: &Path,
        target: &Path,
        local: &xslt_consumer::Local<'_>,
    ) -> Result<(), Failure> {
        let versions = xslt_consumer::Versions::of(&crate::publish_crate::workspace(self)?)?;
        xslt_consumer::check(self, out, target, &versions, Some(local))
    }
}

/// `step` with the environment accumulated by earlier actions.
fn under(step: &Step, env: &[(String, String)]) -> Step {
    let mut step = step.clone();
    step.env.extend_from_slice(env);
    step
}

/// The [`Action::MergedReport`] of `step` into `evidence`.
fn merged_report(step: &Step, evidence: &Path, runner: &mut impl Runner) -> Result<(), Failure> {
    use crate::coverage::union::{Lines, export_args, report_command};
    let (status, log) = runner.combined(step)?;
    if !status.success() {
        eprint!("{log}");
    }
    require(status)?;
    let llvm = runner.check_report(&evidence.join(LLVM_REPORT))?;
    println!("LLVM report over all objects at once: {llvm}");
    let command = report_command(&log)?;
    let mut lines = Lines::default();
    let mut without_data = Vec::new();
    for object in &command.objects {
        let args = export_args(&command, object);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (status, lcov, diagnostics) =
            runner.separated(&Step::new("coverage export", &command.llvm_cov, &refs))?;
        if status.success() {
            lines.merge(&lcov)?;
        } else if diagnostics.contains("no coverage data found") {
            without_data.push(object.as_str());
        } else {
            eprint!("{diagnostics}");
            return Err(Failure::of(status));
        }
        // An object without coverage data (one built without
        // instrumentation) contributes no lines, as in a single llvm-cov run
        // over every object.
    }
    let sources = crate::coverage::check_sources(lines.sources(), |name| runner.physical(name))?;
    runner.write(&evidence.join("coverage.lcov"), &lines.lcov())?;
    let (count, covered) = lines.totals();
    let exact = |lines: u64| {
        u32::try_from(lines)
            .map(f64::from)
            .map_err(|_| format!("{lines} coverage lines exceed the report's range"))
    };
    let percent = exact(covered)? * 100.0 / exact(count)?;
    let summary = serde_json::json!({
        "objects": command.objects.len(),
        "objects_without_data": without_data,
        "sources": sources,
        "count": count,
        "covered": covered,
        "percent": percent,
    });
    runner.write(&evidence.join("coverage.json"), &summary.to_string())?;
    println!("Merged line coverage: {summary}");
    // Both counts fit u32 (checked above), so the products fit u64.
    if covered * 100 < LINE_MINIMUM * count {
        return Err(format!("line coverage {percent:.2}% is below {LINE_MINIMUM}%").into());
    }
    Ok(())
}

/// The [`Action::PackagedTests`] of the packages built below `inputs.evidence`.
fn packaged_tests(
    inputs: &Coverage,
    env: &[(String, String)],
    runner: &mut impl Runner,
) -> Result<(), Failure> {
    let target = inputs.evidence.display().to_string();
    let engine = staged_engine(&inputs.evidence);
    let engine_patch = patch(xslt_package::PACKAGE, &engine);
    let core = runner.unpacked(&inputs.evidence, "xml-sec")?;
    let args = [
        "--workspace".into(),
        "--manifest-path".into(),
        core.join("Cargo.toml").display().to_string(),
        "--all-features".into(),
        "--target-dir".into(),
        target.clone(),
        "--config".into(),
        engine_patch.clone(),
    ];
    runner.token_tests(&inputs.module, &args, env)?;
    // The adapter's archive names the core by version: its tests run against
    // the unpacked core, which is what is published with it. It has no token
    // tests, so they run as plain nextest, without the token runner's feature
    // and target.
    let adapter = runner.unpacked(&inputs.evidence, ADAPTER)?;
    let manifest = adapter.join("Cargo.toml").display().to_string();
    let step = cargo(
        "adapter package tests",
        &[
            "nextest",
            "run",
            "--manifest-path",
            &manifest,
            "--all-features",
            "--target-dir",
            &target,
            "--config",
            &patch("xml-sec", &core),
            "--config",
            &engine_patch,
        ],
    );
    require(runner.status(&under(&step, env))?)?;
    // The same applications run against crates.io once the release is there.
    let applications = inputs.evidence.join("applications");
    runner.create_dir(&applications)?;
    let local = xslt_consumer::Local {
        engine: &engine,
        core: &core,
    };
    runner.applications(&applications, &inputs.evidence, &local)
}

/// Executes `actions` in order; the first failure stops qualification.
pub(crate) fn execute(
    actions: &[Action],
    coverage: Option<&Coverage>,
    runner: &mut impl Runner,
) -> Result<(), Failure> {
    let mut env: Vec<(String, String)> = Vec::new();
    for action in actions {
        let measured = || coverage.ok_or_else(|| Failure::from("coverage inputs are missing"));
        match action {
            Action::Run(step) => require(runner.status(&under(step, &env))?)?,
            Action::CreateEvidence => {
                let coverage = measured()?;
                runner.create_dir(&coverage.evidence)?;
                env.push(("CARGO_ENCODED_RUSTFLAGS".into(), coverage.flags.clone()));
            }
            Action::DropLeftovers(step) => {
                let (status, metadata) = runner.stdout(&under(step, &env))?;
                require(status)?;
                let metadata = serde_json::from_str(&metadata)
                    .map_err(|error| format!("{}: {error}", step.label))?;
                runner.drop_leftovers(&metadata)?;
            }
            Action::ShowEnv(step) => {
                let (status, listing) = runner.stdout(&under(step, &env))?;
                require(status)?;
                env.extend(parse_env(&listing)?);
            }
            Action::TokenTests(args) => runner.token_tests(&measured()?.module, args, &env)?,
            Action::StageEngine(directory) => runner.stage_engine(directory)?,
            Action::PackagedTests => packaged_tests(measured()?, &env, runner)?,
            Action::MergedReport(step) => {
                merged_report(&under(step, &env), &measured()?.evidence, runner)?;
            }
            Action::Record(step, name) => {
                let (status, text) = runner.stdout(&under(step, &env))?;
                require(status)?;
                runner.write(&measured()?.evidence.join(name), &text)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let phase = args.next().unwrap_or_else(|| "all".into());
    let coverage = match (args.next(), std::env::var("PKCS11_MODULE")) {
        (Some(evidence), Ok(module)) if !module.is_empty() => {
            let root = std::fs::canonicalize(crate::repo::root())
                .map_err(|error| format!("resolve the repository root: {error}"))?;
            Some(Coverage {
                // Steps run from the repository root; the caller named it from here.
                evidence: std::path::absolute(&evidence)
                    .map_err(|error| format!("resolve {evidence}: {error}"))?,
                module,
                flags: remapped_flags(
                    std::env::var("CARGO_ENCODED_RUSTFLAGS").ok().as_deref(),
                    std::env::var("RUSTFLAGS").ok().as_deref(),
                    &root,
                ),
            })
        }
        _ => None,
    };
    let actions = plan(&phase, coverage.as_ref())?;
    execute(&actions, coverage.as_ref(), &mut System)
}
