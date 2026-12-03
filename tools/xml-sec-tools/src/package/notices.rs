//! `THIRD-PARTY-NOTICES` of a C library: every crate it links, from the
//! resolved dependency graph of `cargo metadata`, with its license expression
//! and the text of each license, copyright and notice file it ships.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// File names (case-insensitive prefixes) a crate ships its terms in.
const NOTICE_PREFIXES: [&str; 6] = [
    "LICENSE",
    "LICENCE",
    "COPYING",
    "COPYRIGHT",
    "NOTICE",
    "UNLICENSE",
];

/// Whether `name` is a license, copyright or notice file.
pub(crate) fn is_notice_file(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    NOTICE_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

struct Crate<'a> {
    name: &'a str,
    version: &'a str,
    license: Option<&'a str>,
    license_file: Option<&'a str>,
    repository: Option<&'a str>,
    directory: PathBuf,
}

/// The crates `root` links: its normal dependencies, transitively, without
/// build and development dependencies, proc-macro crates (which run in the
/// compiler) or workspace members (covered by the project's own license).
fn linked<'a>(metadata: &'a Value, root: &str) -> Result<Vec<Crate<'a>>, String> {
    let packages: BTreeMap<&str, &Value> = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata lists no packages")?
        .iter()
        .filter_map(|package| Some((package["id"].as_str()?, package)))
        .collect();
    let members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .ok_or("cargo metadata lists no workspace members")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let nodes: BTreeMap<&str, &Value> = metadata["resolve"]["nodes"]
        .as_array()
        .ok_or("cargo metadata has no resolved graph")?
        .iter()
        .filter_map(|node| Some((node["id"].as_str()?, node)))
        .collect();
    let root_id = packages
        .iter()
        .find(|(_, package)| {
            package["name"] == root && members.contains(package["id"].as_str().unwrap_or_default())
        })
        .map(|(id, _)| *id)
        .ok_or_else(|| format!("{root} is not a member of the resolved workspace"))?;

    let is_proc_macro = |package: &Value| {
        package["targets"].as_array().is_some_and(|targets| {
            targets.iter().any(|target| {
                target["kind"]
                    .as_array()
                    .is_some_and(|kinds| kinds.iter().any(|kind| kind == "proc-macro"))
            })
        })
    };

    let mut seen = BTreeSet::from([root_id]);
    let mut pending = vec![root_id];
    while let Some(id) = pending.pop() {
        let node = nodes
            .get(id)
            .ok_or_else(|| format!("{id} is missing from the resolved graph"))?;
        for dependency in node["deps"].as_array().into_iter().flatten() {
            let normal = dependency["dep_kinds"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind["kind"].is_null()));
            let Some(dependency_id) = dependency["pkg"].as_str() else {
                continue;
            };
            let Some(package) = packages.get(dependency_id) else {
                return Err(format!("{dependency_id} is missing from the packages"));
            };
            if normal && !is_proc_macro(package) && seen.insert(dependency_id) {
                pending.push(dependency_id);
            }
        }
    }

    let mut crates = Vec::new();
    for id in seen {
        if members.contains(id) {
            continue;
        }
        let package = packages[id];
        let manifest = package["manifest_path"]
            .as_str()
            .ok_or_else(|| format!("{id} has no manifest path"))?;
        crates.push(Crate {
            name: package["name"].as_str().unwrap_or_default(),
            version: package["version"].as_str().unwrap_or_default(),
            license: package["license"].as_str(),
            license_file: package["license_file"].as_str(),
            repository: package["repository"].as_str(),
            directory: Path::new(manifest)
                .parent()
                .ok_or_else(|| format!("{id} has no package directory"))?
                .to_path_buf(),
        });
    }
    crates.sort_by(|a, b| (a.name, a.version).cmp(&(b.name, b.version)));
    Ok(crates)
}

/// The notices of every crate `root` links. `files` lists a package
/// directory, `read` reads one file; a crate that declares neither a license
/// expression nor any license file fails the generation.
pub(crate) fn render(
    metadata: &Value,
    root: &str,
    files: impl Fn(&Path) -> Vec<PathBuf>,
    read: impl Fn(&Path) -> Result<String, String>,
) -> Result<String, String> {
    let mut out = String::from(
        "Third-party software linked into this library, with the terms it is\n\
         distributed under.\n",
    );
    for package in linked(metadata, root)? {
        let mut notices: Vec<PathBuf> = files(&package.directory)
            .into_iter()
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(is_notice_file)
            })
            .collect();
        if let Some(file) = package.license_file {
            let file = package.directory.join(file);
            if !notices.contains(&file) {
                notices.push(file);
            }
        }
        notices.sort();
        if package.license.is_none() && notices.is_empty() {
            return Err(format!(
                "{} {} declares no license and ships no license file",
                package.name, package.version
            ));
        }
        let title = format!("{} {}", package.name, package.version);
        let _ = write!(out, "\n{title}\n{}\n", "=".repeat(title.len()));
        if let Some(license) = package.license {
            let _ = writeln!(out, "License: {license}");
        }
        if let Some(repository) = package.repository {
            let _ = writeln!(out, "Source: {repository}");
        }
        for notice in notices {
            let name = notice
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let _ = write!(out, "\n--- {name} ---\n\n");
            let text = read(&notice)?;
            out.push_str(text.trim_end());
            out.push('\n');
        }
    }
    Ok(out)
}
