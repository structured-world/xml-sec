//! `xslt-consumer OUT_DIR`: builds and runs two new applications against
//! crates.io, one with the XSLT engine alone and one with the engine beside
//! `xml-sec` and its XSLT transform.
//!
//! The programs (`consumer/` of this crate) check their own results. The
//! applications ask for the versions of this checkout, so the command passes
//! only once those are published; before that the package gate runs the same
//! applications against the packages it built.

use crate::publish_crate::version;
use crate::repo::{Failure, Run, Step, System, require, root};
use crate::xslt_package::{self, CRATES_IO, create_output};
use serde_json::Value;
use std::path::Path;

#[cfg(test)]
mod tests;

const ENGINE: &str = include_str!("../consumer/engine.rs");

/// One application: its name, its program and whether it uses the core.
struct Application {
    name: &'static str,
    program: &'static str,
    core: bool,
}

const APPLICATIONS: [Application; 2] = [
    Application {
        name: "alone",
        program: include_str!("../consumer/alone.rs"),
        core: false,
    },
    Application {
        name: "beside",
        program: include_str!("../consumer/beside.rs"),
        core: true,
    },
];

/// The versions under test.
pub(crate) struct Versions {
    pub(crate) engine: String,
    pub(crate) core: String,
}

impl Versions {
    /// Those of the workspace whose `cargo metadata` this is.
    pub(crate) fn of(metadata: &Value) -> Result<Self, String> {
        let of = |package| {
            version(metadata, package).ok_or_else(|| format!("missing {package} manifest"))
        };
        Ok(Self {
            engine: of(xslt_package::PACKAGE)?,
            core: of("xml-sec")?,
        })
    }
}

/// Local directories to take the packages from instead of crates.io.
pub(crate) struct Local<'a> {
    pub(crate) engine: &'a Path,
    pub(crate) core: &'a Path,
}

/// The Cargo configuration that takes `package` from `directory`.
pub(crate) fn patch(package: &str, directory: &Path) -> String {
    format!("patch.crates-io.{package}.path=\"{}\"", directory.display())
}

/// The manifest of `application`. It requires exactly the versions under test:
/// a rerun for an older release must not take a newer one.
fn manifest(application: &Application, versions: &Versions) -> String {
    let core = if application.core {
        format!(
            "xml-sec = {{ version = \"={}\",features = [\"xslt\"] }}\n",
            versions.core
        )
    } else {
        String::new()
    };
    // The empty table keeps Cargo from looking for a workspace above.
    format!(
        "[package]\nname = \"application\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
         publish = false\n\n[workspace]\n\n[dependencies]\n{core}xml-sec-xslt = \"={}\"\n",
        versions.engine
    )
}

/// Writes `application` to the new directory `directory`.
fn write(application: &Application, versions: &Versions, directory: &Path) -> Result<(), String> {
    let source = directory.join("src");
    let failed = |error| format!("{}: {error}", directory.display());
    std::fs::create_dir(directory)
        .and_then(|()| std::fs::create_dir(&source))
        .map_err(failed)?;
    for (path, text) in [
        (
            directory.join("Cargo.toml"),
            manifest(application, versions).as_str(),
        ),
        (source.join("main.rs"), application.program),
        (source.join("engine.rs"), ENGINE),
    ] {
        std::fs::write(path, text).map_err(failed)?;
    }
    Ok(())
}

/// Requires the graph of an application to hold each expected package of this
/// project exactly once, at its version and from `local` directories or
/// crates.io, and everything else from crates.io.
fn check_graph(
    metadata: &Value,
    application: &Application,
    versions: &Versions,
    local: bool,
) -> Result<(), String> {
    let mut expected = vec![(xslt_package::PACKAGE, versions.engine.as_str())];
    if application.core {
        expected.push(("xml-sec", versions.core.as_str()));
    }
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata lists no packages")?;
    let mut found = Vec::new();
    for package in packages {
        let name = package["name"].as_str().unwrap_or_default();
        if name == "application" {
            continue;
        }
        let own = name.starts_with("xml-sec");
        if own {
            found.push((name, package["version"].as_str().unwrap_or_default()));
        }
        let from_directory = package["source"].is_null();
        if from_directory != (own && local) || !(from_directory || package["source"] == CRATES_IO) {
            return Err(format!(
                "{}: {name} comes from {}",
                application.name, package["source"]
            ));
        }
    }
    found.sort_unstable();
    expected.sort_unstable();
    if found == expected {
        Ok(())
    } else {
        Err(format!(
            "{}: the graph holds {found:?}, expected {expected:?}",
            application.name
        ))
    }
}

/// Builds and runs both applications in the existing directory `out`, with
/// `target` as their build directory.
pub(crate) fn check(
    run: &mut impl Run,
    out: &Path,
    target: &Path,
    versions: &Versions,
    local: Option<&Local<'_>>,
) -> Result<(), Failure> {
    let target = target.display().to_string();
    for application in &APPLICATIONS {
        let directory = out.join(application.name);
        write(application, versions, &directory)?;
        let mut patches = Vec::new();
        if let Some(local) = local {
            patches.push(patch(xslt_package::PACKAGE, local.engine));
            // Cargo warns about a patch nothing in the graph uses.
            if application.core {
                patches.push(patch("xml-sec", local.core));
            }
        }
        let step = |label: &str, args: &[&str]| {
            let mut step = Step::new(format!("{} {label}", application.name), "cargo", args)
                .in_directory(&directory)
                .with_env("CARGO_TARGET_DIR", target.as_str());
            for patch in &patches {
                step.args.extend(["--config".to_owned(), patch.clone()]);
            }
            step
        };
        let (status, metadata) =
            run.stdout(&step("graph", &["metadata", "--format-version", "1"]))?;
        require(status)?;
        let metadata = serde_json::from_str(&metadata)
            .map_err(|error| format!("cargo metadata of {}: {error}", application.name))?;
        check_graph(&metadata, application, versions, local.is_some())?;
        require(run.status(&step("program", &["run"]))?)?;
    }
    Ok(())
}

pub(crate) fn run(args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let args: Vec<String> = args.collect();
    let [out] = args.as_slice() else {
        return Err(Failure {
            code: 2,
            message: "usage: xml-sec-tools xslt-consumer OUT_DIR".into(),
        });
    };
    let versions = Versions::of(&crate::publish_crate::workspace(&mut System)?)?;
    let out = create_output(&root(), Path::new(out))?;
    check(&mut System, &out, &out.join("build"), &versions, None)
}
