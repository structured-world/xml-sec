//! `xslt-package OUT_DIR`: builds the self-contained package of the XSLT
//! engine and qualifies its archive.
//!
//! The engine's sources are the ones `xml-sec` compiles, outside the engine's
//! crate directory, where Cargo cannot package them. This command copies them
//! into `OUT_DIR/source` with a manifest derived from the crate's own, runs
//! `cargo package` there and works on the unpacked archive from then on: its
//! dependency graph, lints, tests, documentation examples and example
//! programs, and its contract tests on the oldest toolchain it declares.
//! `OUT_DIR` is new and lies outside the repository, so nothing the archive
//! misses can be found through the checkout.

use crate::hardening::unpacked_package;
use crate::repo::{Failure, Run, Step, System, require, root};
use crate::xades::package::tracked;
use serde_json::Value;
use std::path::{Path, PathBuf};
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, value};

#[cfg(test)]
mod tests;

pub(crate) const PACKAGE: &str = "xml-sec-xslt";
const MANIFEST: &str = "crates/xml-sec-xslt/Cargo.toml";

/// How `cargo metadata` names crates.io, whichever protocol reads its index.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// Repository files and directories of the package, and where they go.
const CONTENTS: [(&str, &str); 13] = [
    ("src/xslt_crate.rs", "src/lib.rs"),
    ("src/collections.rs", "src/collections.rs"),
    ("src/collections", "src/collections"),
    ("src/hard_limits/xpath.rs", "src/hard_limits/xpath.rs"),
    ("src/sxd_document", "src/sxd_document"),
    ("src/sxd_xpath", "src/sxd_xpath"),
    ("src/xml_input", "src/xml_input"),
    ("src/xslt", "src/xslt"),
    ("crates/xml-sec-xslt/examples", "examples"),
    ("crates/xml-sec-xslt/tests/package.rs", "tests/package.rs"),
    ("crates/xml-sec-xslt/README.md", "README.md"),
    (
        "crates/xml-sec-xslt/LICENSE-THIRD-PARTY",
        "LICENSE-THIRD-PARTY",
    ),
    ("LICENSE", "LICENSE"),
];

/// The example programs; each checks its own results.
const EXAMPLES: [&str; 2] = ["resources", "transform"];

/// Dev-dependencies of the packaged tests. The others serve the oracle tests
/// and measurements, which stay in the repository.
const DEV_DEPENDENCIES: [&str; 1] = ["peresil"];

/// Features the shared sources name and the package does not have: `embedded`
/// marks `xml-sec`'s own build, `benchmark-internals` serves the repository's
/// measurements.
const ABSENT_FEATURES: [&str; 2] = ["embedded", "benchmark-internals"];

/// The table `name` of `manifest`.
fn table<'a>(manifest: &'a mut DocumentMut, name: &str) -> Result<&'a mut Table, String> {
    manifest
        .get_mut(name)
        .and_then(Item::as_table_mut)
        .ok_or_else(|| format!("{MANIFEST} has no [{name}] table"))
}

/// The package's manifest: the crate's, with the library at Cargo's default
/// place and without what refers to the repository.
pub(crate) fn package_manifest(crate_manifest: &str) -> Result<String, String> {
    let mut manifest: DocumentMut = crate_manifest
        .parse()
        .map_err(|error| format!("{MANIFEST}: {error}"))?;
    // Its comments explain the shared source path, which the package lacks.
    table(&mut manifest, "lib")?;
    manifest.remove("lib");
    for targets in ["example", "bench", "test"] {
        if let Some(targets) = manifest
            .get_mut(targets)
            .and_then(Item::as_array_of_tables_mut)
        {
            targets.retain(|target| {
                !target
                    .get("path")
                    .and_then(Item::as_str)
                    .is_some_and(|path| path.starts_with(".."))
            });
        }
    }
    table(&mut manifest, "features")?.remove("benchmark-internals");
    table(&mut manifest, "dev-dependencies")?.retain(|name, _| DEV_DEPENDENCIES.contains(&name));

    let mut features = Array::new();
    features.push(format!(
        "cfg(feature, values({}))",
        ABSENT_FEATURES.map(|name| format!("{name:?}")).join(", ")
    ));
    let mut unexpected = InlineTable::new();
    unexpected.insert("level", "warn".into());
    unexpected.insert("check-cfg", features.into());
    let lints = table(&mut manifest, "lints")?;
    lints.remove("workspace");
    lints.set_implicit(true);
    let mut rust = Table::new();
    rust.insert("unexpected_cfgs", value(unexpected));
    lints.insert("rust", Item::Table(rust));

    for dependencies in ["dependencies", "dev-dependencies"] {
        for (name, dependency) in table(&mut manifest, dependencies)?.iter() {
            if dependency.get("path").is_some() || dependency.get("workspace").is_some() {
                return Err(format!(
                    "{MANIFEST}: {name} of [{dependencies}] is not in the registry"
                ));
            }
        }
    }
    Ok(manifest.to_string())
}

/// The packaged name of the tracked file `name` below the entry `from`.
fn packaged_name(name: &str, from: &str, to: &str) -> Result<PathBuf, String> {
    let below = Path::new(name)
        .strip_prefix(from)
        .map_err(|_| format!("{name} is not below {from}"))?;
    // Joining an empty path would add a separator to a file entry's name.
    Ok(if below.as_os_str().is_empty() {
        to.into()
    } else {
        Path::new(to).join(below)
    })
}

/// Writes the package's directory to `package`.
pub(crate) fn stage(repository: &Path, package: &Path) -> Result<(), String> {
    let write = |to: &Path, bytes: &[u8]| {
        let path = package.join(to);
        let parent = path.parent().ok_or("a packaged file has a directory")?;
        std::fs::create_dir_all(parent)
            .and_then(|()| std::fs::write(&path, bytes))
            .map_err(|error| format!("{}: {error}", path.display()))
    };
    let read = |name: &str| {
        std::fs::read(repository.join(name)).map_err(|error| format!("{name}: {error}"))
    };
    for (from, to) in CONTENTS {
        let files = tracked(repository, from)?;
        if files.is_empty() {
            return Err(format!("{from} is not in the repository"));
        }
        for name in files {
            write(&packaged_name(&name, from, to)?, &read(&name)?)?;
        }
    }
    let manifest = String::from_utf8(read(MANIFEST)?)
        .map_err(|error| format!("{MANIFEST} is not UTF-8: {error}"))?;
    write(
        Path::new("Cargo.toml"),
        package_manifest(&manifest)?.as_bytes(),
    )
}

/// The oldest toolchain the package declares, from `cargo metadata` of its
/// archive, whose graph must come from crates.io and hold no other package of
/// this project.
pub(crate) fn oldest_toolchain(metadata: &Value) -> Result<String, String> {
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata lists no packages")?;
    let mut oldest = None;
    for package in packages {
        let name = package["name"].as_str().unwrap_or_default();
        if name == PACKAGE {
            oldest = package["rust_version"].as_str();
        } else if name.starts_with("xml-sec") {
            return Err(format!("the packaged engine depends on {name}"));
        } else if package["source"] != CRATES_IO {
            return Err(format!(
                "the packaged engine takes {name} from outside crates.io"
            ));
        }
    }
    oldest
        .map(str::to_owned)
        .ok_or_else(|| format!("{PACKAGE} declares no rust-version"))
}

/// Runs the package's qualification in the new directory `out`.
pub(crate) fn qualify(
    run: &mut impl Run,
    out: &Path,
    unpacked: impl FnOnce(&Path) -> Result<PathBuf, String>,
) -> Result<(), Failure> {
    let build = out.join("build");
    let build_name = build.display().to_string();
    let source = out.join("source");
    let step = |label: &str, program: &str, args: &[&str], directory: &Path| {
        Step::new(label, program, args)
            .in_directory(directory)
            .with_env("CARGO_TARGET_DIR", build_name.as_str())
    };
    require(run.status(&step("package", "cargo", &["package"], &source))?)?;

    let archive = unpacked(&build)?;
    let step = |label: &str, program: &str, args: &[&str]| step(label, program, args, &archive);
    let (status, metadata) = run.stdout(&step(
        "dependency graph",
        "cargo",
        &["metadata", "--format-version", "1", "--all-features"],
    ))?;
    require(status)?;
    let metadata = serde_json::from_str(&metadata)
        .map_err(|error| format!("cargo metadata of the archive: {error}"))?;
    let oldest = oldest_toolchain(&metadata)?;

    let mut steps = vec![
        step(
            "lints",
            "cargo",
            &["clippy", "--all-targets", "--", "-D", "warnings"],
        ),
        step("tests", "cargo", &["nextest", "run"]),
        // Without `std` the engine compiles its ordered lookup tables instead of
        // the hash tables, which no step with the default features reaches.
        step(
            "lints without default features",
            "cargo",
            &[
                "clippy",
                "--all-targets",
                "--no-default-features",
                "--",
                "-D",
                "warnings",
            ],
        ),
        step(
            "tests without default features",
            "cargo",
            &["nextest", "run", "--no-default-features"],
        ),
        step("documentation examples", "cargo", &["test", "--doc"]),
    ];
    steps.extend(EXAMPLES.map(|name| step(name, "cargo", &["run", "--example", name])));
    steps.push(step(
        "oldest toolchain",
        "rustup",
        &["toolchain", "install", &oldest, "--profile", "minimal"],
    ));
    // `rustup run` replaces the toolchain this tool itself was started with.
    steps.push(step(
        "tests on the oldest toolchain",
        "rustup",
        &[
            "run", &oldest, "cargo", "nextest", "run", "--test", "package",
        ],
    ));
    for step in &steps {
        println!("{}: {} {}", step.label, step.program, step.args.join(" "));
        require(run.status(step)?)?;
    }
    println!("{PACKAGE} is qualified from {}", archive.display());
    Ok(())
}

/// Creates the output directory, which must be new and outside `repository`:
/// below it Cargo would find the workspace's manifest and configuration.
pub(crate) fn create_output(repository: &Path, out: &Path) -> Result<PathBuf, String> {
    let resolve = |path: &Path| {
        std::fs::canonicalize(path).map_err(|error| format!("resolve {}: {error}", path.display()))
    };
    let absolute =
        std::path::absolute(out).map_err(|error| format!("resolve {}: {error}", out.display()))?;
    let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) else {
        return Err(format!("{} names no new directory", out.display()));
    };
    let parent = resolve(parent)?;
    if parent.starts_with(resolve(repository)?) {
        return Err(format!("{} is inside the repository", out.display()));
    }
    let out = parent.join(name);
    std::fs::create_dir(&out).map_err(|error| format!("create {}: {error}", out.display()))?;
    Ok(out)
}

pub(crate) fn run(args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let args: Vec<String> = args.collect();
    let [out] = args.as_slice() else {
        return Err(Failure {
            code: 2,
            message: "usage: xml-sec-tools xslt-package OUT_DIR".into(),
        });
    };
    let repository = root();
    let out = create_output(&repository, Path::new(out))?;
    stage(&repository, &out.join("source"))?;
    qualify(&mut System, &out, |build| unpacked_package(build, PACKAGE))
}
