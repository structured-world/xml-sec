//! `sdk-consumer OUT_DIR`: builds and runs two new applications outside the
//! workspace, one that validates signatures and one that implements a format.
//!
//! Each has one dependency, the SDK of this checkout, and a dependency
//! graph of its own, so features another workspace member turns on cannot help
//! it. The programs (`consumer/` of this crate) check their own results.

use crate::repo::{Failure, Run, Step, System, require, root};
use crate::xslt_package::{CRATES_IO, create_output};
use serde_json::Value;
use std::path::Path;

#[cfg(test)]
mod tests;

/// One application.
struct Application {
    name: &'static str,
    program: &'static str,
    /// Whether it takes the SDK with its default features.
    default_features: bool,
    /// Every package of this repository in its graph.
    own: &'static [&'static str],
    /// The directory it takes its documents from.
    documents: Option<&'static str>,
}

/// The one dependency of each application and where the checkout has it.
const SDK: (&str, &str) = ("structured-signature", "sdk");

const APPLICATIONS: [Application; 2] = [
    Application {
        name: "validation",
        program: include_str!("../consumer/validation.rs"),
        default_features: true,
        own: &["structured-signature", "xml-sec", "xml-sec-xades"],
        documents: Some("crates/xml-sec-xades/tests/fixtures/levels"),
    },
    Application {
        name: "format",
        program: include_str!("../consumer/format.rs"),
        default_features: false,
        own: &["structured-signature"],
        documents: None,
    },
];

/// Writes `application`, which takes the SDK from `repository`, to the new
/// directory `directory`.
fn write(application: &Application, repository: &Path, directory: &Path) -> Result<(), String> {
    let (package, path) = SDK;
    let mut dependency = toml_edit::InlineTable::new();
    let path = repository.join(path).display().to_string();
    dependency.insert("path", path.into());
    dependency.insert("default-features", application.default_features.into());
    // The empty table keeps Cargo from looking for a workspace above.
    let manifest = format!(
        "[package]\nname = \"application\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
         publish = false\n\n[workspace]\n\n[dependencies]\n{package} = {dependency}\n"
    );
    let source = directory.join("src");
    std::fs::create_dir(directory)
        .and_then(|()| std::fs::create_dir(&source))
        .and_then(|()| std::fs::write(directory.join("Cargo.toml"), manifest))
        .and_then(|()| std::fs::write(source.join("main.rs"), application.program))
        .map_err(|error| format!("{}: {error}", directory.display()))
}

fn names<'m>(values: &'m Value, key: &str) -> Vec<&'m str> {
    let values = values.as_array().map(Vec::as_slice).unwrap_or_default();
    values
        .iter()
        .filter_map(|value| value[key].as_str())
        .collect()
}

/// Requires the graph to hold exactly the packages `application` states, from
/// the checkout and not from a registry, and the XML packages to know nothing
/// of the SDK.
fn check_graph(metadata: &Value, application: &Application) -> Result<(), String> {
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata lists no packages")?;
    let mut own = Vec::new();
    for package in packages {
        let name = package["name"].as_str().unwrap_or_default();
        let of_checkout = name == SDK.0 || name == "xml-sec" || name.starts_with("xml-sec-");
        if package["source"].is_null() {
            if name != "application" {
                own.push(name);
            }
        } else if of_checkout || package["source"] != CRATES_IO {
            return Err(format!(
                "{}: {name} comes from {}",
                application.name, package["source"]
            ));
        }
        let below = matches!(name, "xml-sec" | "xml-sec-xades");
        if below && names(&package["dependencies"], "name").contains(&SDK.0) {
            return Err(format!("{name} depends on the SDK"));
        }
    }
    own.sort_unstable();
    if own != application.own {
        return Err(format!(
            "{}: the graph holds {own:?}, expected {:?}",
            application.name, application.own
        ));
    }
    Ok(())
}

/// Builds and runs both applications in the existing directory `out`.
fn check(run: &mut impl Run, repository: &Path, out: &Path) -> Result<(), Failure> {
    let target = out.join("build").display().to_string();
    for application in &APPLICATIONS {
        let directory = out.join(application.name);
        write(application, repository, &directory)?;
        let step = |label: &str, args: &[&str]| {
            Step::new(format!("{} {label}", application.name), "cargo", args)
                .in_directory(&directory)
                .with_env("CARGO_TARGET_DIR", target.as_str())
        };
        let (status, metadata) =
            run.stdout(&step("graph", &["metadata", "--format-version", "1"]))?;
        require(status)?;
        let metadata = serde_json::from_str(&metadata)
            .map_err(|error| format!("cargo metadata of {}: {error}", application.name))?;
        check_graph(&metadata, application)?;
        let documents = application
            .documents
            .map(|path| repository.join(path).display().to_string());
        let mut args = vec!["run", "--"];
        args.extend(documents.as_deref());
        require(run.status(&step("program", &args))?)?;
    }
    Ok(())
}

pub(crate) fn run(args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let args: Vec<String> = args.collect();
    let [out] = args.as_slice() else {
        return Err(Failure {
            code: 2,
            message: "usage: xml-sec-tools sdk-consumer OUT_DIR".into(),
        });
    };
    let repository = root();
    let out = create_output(&repository, Path::new(out))?;
    check(&mut System, &repository, &out)
}
