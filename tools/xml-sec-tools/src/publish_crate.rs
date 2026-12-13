//! `publish-crate PACKAGE`: publishes a workspace package once. crates.io can
//! accept an immutable upload before Cargo stops waiting for the sparse index,
//! so visibility, not the publish command's status, decides the outcome and a
//! rerun never uploads the same version again.

use crate::repo::{Failure, Run, Step, System};
use serde_json::Value;
use std::time::Duration;

#[cfg(test)]
mod tests;

const ATTEMPTS: u32 = 30;
const INTERVAL: Duration = Duration::from_secs(10);

/// The version of workspace package `package` in `cargo metadata` output.
pub(crate) fn version(metadata: &Value, package: &str) -> Option<String> {
    metadata["packages"]
        .as_array()?
        .iter()
        .find(|candidate| candidate["name"] == package)?["version"]
        .as_str()
        .map(str::to_owned)
}

/// Whether `package@version` is visible on crates.io. Without an explicit
/// registry Cargo resolves the checked-out workspace package and reports an
/// unpublished release as available.
fn published(run: &mut impl Run, package: &str, version: &str) -> Result<bool, String> {
    let query = Step::new(
        "registry lookup",
        "cargo",
        &[
            "info",
            "--registry",
            "crates-io",
            &format!("{package}@{version}"),
        ],
    );
    Ok(run.combined(&query)?.0.success())
}

fn workspace(run: &mut impl Run) -> Result<Value, Failure> {
    let metadata = Step::new(
        "workspace metadata",
        "cargo",
        &["metadata", "--no-deps", "--format-version", "1"],
    );
    let (status, text) = run.stdout(&metadata)?;
    crate::repo::require(status)?;
    Ok(serde_json::from_str(&text).map_err(|error| format!("cargo metadata: {error}"))?)
}

/// GitHub dispatches one event per tag, in no guaranteed order. Wait before
/// obtaining the short-lived publishing token, never publish a sibling here.
fn prepare(run: &mut impl Run, tag: &str, mut wait: impl FnMut()) -> Result<&'static str, Failure> {
    let metadata = workspace(run)?;
    let core = version(&metadata, "xml-sec").ok_or("missing xml-sec manifest")?;
    if tag.strip_prefix('v') == Some(core.as_str()) {
        return Ok("xml-sec");
    }
    let adapter = version(&metadata, "xml-sec-xades").ok_or("missing xml-sec-xades manifest")?;
    if tag.strip_prefix("xml-sec-xades-v") != Some(adapter.as_str()) {
        return Err(format!("release tag {tag} does not match a package version").into());
    }
    for attempt in 1..=ATTEMPTS {
        if published(run, "xml-sec", &core)? {
            return Ok("xml-sec-xades");
        }
        if attempt < ATTEMPTS {
            eprintln!("Waiting for xml-sec {core} on crates.io ({attempt}/{ATTEMPTS})");
            wait();
        }
    }
    Err(format!("xml-sec {core} is not visible on crates.io").into())
}

pub(crate) fn release_package(args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let args: Vec<_> = args.collect();
    let [tag] = args.as_slice() else {
        return Err("usage: release-package TAG".into());
    };
    let package = prepare(&mut System, tag, || std::thread::sleep(INTERVAL))?;
    println!("{package}");
    Ok(())
}

pub(crate) fn execute(
    run: &mut impl Run,
    package: &str,
    mut wait: impl FnMut(),
) -> Result<(), Failure> {
    let metadata = workspace(run)?;
    let version = version(&metadata, package)
        .ok_or_else(|| format!("workspace package {package} was not found"))?;
    if published(run, package, &version)? {
        println!("{package} {version} is already published");
        return Ok(());
    }
    let uploaded = run
        .status(&Step::new("publish", "cargo", &["publish", "-p", package]))?
        .success();
    for attempt in 1..=ATTEMPTS {
        if published(run, package, &version)? {
            if !uploaded {
                println!("{package} {version} became visible after the publish command failed");
            }
            return Ok(());
        }
        println!("{package} {version} is not visible yet (attempt {attempt}/{ATTEMPTS})");
        wait();
    }
    Err(format!("{package} {version} was not published").into())
}

pub(crate) fn run(args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let args: Vec<String> = args.collect();
    let [package] = args.as_slice() else {
        return Err("usage: publish-crate PACKAGE".into());
    };
    execute(&mut System, package, || std::thread::sleep(INTERVAL))
}
