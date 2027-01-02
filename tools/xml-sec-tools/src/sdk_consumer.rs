//! `sdk-consumer OUT_DIR [NAME [ARGUMENT...]]`: builds and runs new
//! applications outside the workspace: one validates signatures, one keeps the
//! EU trusted lists in files, one implements a format, one checks JWS
//! signatures with a provider of its own, and one makes `CAdES` signatures with
//! the packages the SDK builds on and without the SDK. NAME selects one of them
//! and passes it the arguments.
//!
//! Each has a dependency graph of its own, so features another workspace
//! member turns on cannot help it. The programs (`consumer/` of this crate)
//! check their own results.

use crate::repo::{Failure, Run, Step, System, require, root};
use crate::xslt_package::{CRATES_IO, create_output};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

#[cfg(test)]
mod tests;

/// One application.
struct Application {
    name: &'static str,
    program: &'static str,
    /// The other source files, by name.
    modules: &'static [(&'static str, &'static str)],
    /// How it takes the SDK of this checkout, if it does.
    sdk: Option<Selection>,
    /// The registry packages it uses itself, as the SDK's manifest requires
    /// them.
    dependencies: &'static [&'static str],
    /// Every package of this repository in its graph.
    own: &'static [&'static str],
    /// Packages of other formats, which its graph has to do without.
    absent: &'static [&'static str],
    /// The directory it takes its documents from.
    documents: Option<&'static str>,
}

/// What an application turns on in the SDK.
struct Selection {
    default_features: bool,
    features: &'static [&'static str],
}

/// The package most applications take and where the checkout has it.
const SDK: (&str, &str) = ("structured-signature", "sdk");

const AWS_LC: (&str, &str) = ("aws_lc.rs", include_str!("../consumer/aws_lc.rs"));

const APPLICATIONS: [Application; 5] = [
    Application {
        name: "validation",
        program: include_str!("../consumer/validation.rs"),
        modules: &[],
        sdk: Some(Selection {
            default_features: true,
            features: &[],
        }),
        dependencies: &[],
        own: &["structured-signature", "xml-sec", "xml-sec-xades"],
        absent: &[],
        documents: Some("crates/xml-sec-xades/tests/fixtures/levels"),
    },
    Application {
        name: "trusted-lists",
        program: include_str!("../consumer/trusted_lists.rs"),
        modules: &[],
        sdk: Some(Selection {
            default_features: true,
            features: &["eu-trusted-lists"],
        }),
        dependencies: &[],
        own: &["structured-signature", "xml-sec", "xml-sec-xades"],
        absent: &[],
        documents: Some("sdk/tests/fixtures/trusted-lists"),
    },
    Application {
        name: "format",
        program: include_str!("../consumer/format.rs"),
        modules: &[],
        sdk: Some(Selection {
            default_features: false,
            features: &[],
        }),
        dependencies: &[],
        own: &["structured-signature"],
        absent: &[],
        documents: None,
    },
    Application {
        name: "jws",
        program: include_str!("../consumer/jws.rs"),
        modules: &[AWS_LC],
        sdk: Some(Selection {
            default_features: false,
            features: &["std", "jws"],
        }),
        dependencies: &[
            "aws-lc-rs",
            "structured-asn1",
            "structured-base64",
            "structured-cms",
            "structured-jades",
            "structured-pkix",
            "thiserror",
        ],
        own: &["structured-signature"],
        absent: &[],
        documents: Some("sdk/tests/fixtures/jws"),
    },
    Application {
        name: "cades",
        program: include_str!("../consumer/cades/main.rs"),
        modules: &[
            AWS_LC,
            (
                "extension.rs",
                include_str!("../consumer/cades/extension.rs"),
            ),
            ("fixtures.rs", include_str!("../consumer/cades/fixtures.rs")),
            (
                "production.rs",
                include_str!("../consumer/cades/production.rs"),
            ),
        ],
        sdk: None,
        dependencies: &[
            "aws-lc-rs",
            "structured-asn1",
            "structured-cades",
            "structured-cms",
            "structured-pkix",
            "thiserror",
        ],
        own: &[],
        absent: &[
            "structured-asic",
            "structured-jades",
            "structured-pades",
            "structured-xades",
        ],
        documents: Some("sdk/tests/fixtures/cades"),
    },
];

/// The requirement the manifest of the SDK states for `name`, so that the
/// application and the SDK agree on one version.
fn requirement(sdk: &toml_edit::DocumentMut, name: &str) -> Result<toml_edit::Value, String> {
    let mut stated = ["dependencies", "dev-dependencies"]
        .into_iter()
        .find_map(|table| sdk.get(table)?.get(name)?.as_value())
        .ok_or_else(|| format!("{} does not depend on {name}", SDK.0))?
        .clone();
    if let Some(table) = stated.as_inline_table_mut() {
        table.remove("optional");
    }
    stated.decor_mut().clear();
    Ok(stated)
}

/// Writes `application`, which takes the SDK from `repository`, to the new
/// directory `directory`.
fn write(application: &Application, repository: &Path, directory: &Path) -> Result<(), String> {
    let (package, path) = SDK;
    let sdk = repository.join(path);
    // The empty table keeps Cargo from looking for a workspace above.
    let mut manifest = String::from(
        "[package]\nname = \"application\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
         publish = false\n\n[workspace]\n\n[dependencies]\n",
    );
    if let Some(selection) = &application.sdk {
        let mut dependency = toml_edit::InlineTable::new();
        dependency.insert("path", sdk.display().to_string().into());
        dependency.insert("default-features", selection.default_features.into());
        let features: toml_edit::Array = selection.features.iter().copied().collect();
        dependency.insert("features", features.into());
        manifest.extend([package, " = ", &dependency.to_string(), "\n"]);
    }
    let stated = sdk.join("Cargo.toml");
    let located = |error: &dyn std::fmt::Display| format!("{}: {error}", stated.display());
    let text = std::fs::read_to_string(&stated).map_err(|error| located(&error))?;
    let document = text
        .parse::<toml_edit::DocumentMut>()
        .map_err(|error| located(&error))?;
    for name in application.dependencies {
        let requirement = requirement(&document, name)?;
        manifest.extend([name, " = ", &requirement.to_string(), "\n"]);
    }
    let source = directory.join("src");
    std::fs::create_dir(directory)
        .and_then(|()| std::fs::create_dir(&source))
        .and_then(|()| std::fs::write(directory.join("Cargo.toml"), manifest))
        .and_then(|()| std::fs::write(source.join("main.rs"), application.program))
        .and_then(|()| {
            let mut modules = application.modules.iter();
            modules.try_for_each(|(name, text)| std::fs::write(source.join(name), text))
        })
        .map_err(|error| format!("{}: {error}", directory.display()))
}

fn names<'m>(values: &'m Value, key: &str) -> Vec<&'m str> {
    let values = values.as_array().map(Vec::as_slice).unwrap_or_default();
    values
        .iter()
        .filter_map(|value| value[key].as_str())
        .collect()
}

/// Requires the graph to hold the program, exactly the packages of this
/// repository that `application` states, from the checkout and not from a
/// registry, and none it has to do without; and the XML packages to know
/// nothing of the SDK.
///
/// `built` is the package list of `cargo tree`. The metadata alone also lists
/// an optional package that a feature names weakly (`package?/feature`) and
/// that nothing turns on.
fn check_graph(metadata: &Value, built: &str, application: &Application) -> Result<(), String> {
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata lists no packages")?;
    let built: BTreeSet<_> = built
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    for name in application.dependencies {
        if !built.contains(name) {
            return Err(format!("{}: {name} is not built", application.name));
        }
    }
    let mut own = Vec::new();
    for package in packages {
        let name = package["name"].as_str().unwrap_or_default();
        if !built.contains(name) {
            continue;
        }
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
        if application.absent.contains(&name) {
            return Err(format!("{}: the graph holds {name}", application.name));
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

/// Builds `application` in the existing directory `out` and runs it with its
/// documents and `arguments`.
fn check(
    run: &mut impl Run,
    repository: &Path,
    out: &Path,
    application: &Application,
    arguments: &[String],
) -> Result<(), Failure> {
    let target = out.join("build").display().to_string();
    let directory = out.join(application.name);
    write(application, repository, &directory)?;
    let step = |label: &str, args: &[&str]| {
        Step::new(format!("{} {label}", application.name), "cargo", args)
            .in_directory(&directory)
            .with_env("CARGO_TARGET_DIR", target.as_str())
    };
    let (status, metadata) = run.stdout(&step("graph", &["metadata", "--format-version", "1"]))?;
    require(status)?;
    let metadata = serde_json::from_str(&metadata)
        .map_err(|error| format!("cargo metadata of {}: {error}", application.name))?;
    let tree = [
        "tree",
        "--edges",
        "normal,build",
        "--prefix",
        "none",
        "--format",
        "{p}",
    ];
    let (status, built) = run.stdout(&step("packages", &tree))?;
    require(status)?;
    check_graph(&metadata, &built, application)?;
    let documents = application
        .documents
        .map(|path| repository.join(path).display().to_string());
    let mut args = vec!["run", "--"];
    args.extend(documents.as_deref());
    args.extend(arguments.iter().map(String::as_str));
    require(run.status(&step("program", &args))?)
}

/// The applications `name` selects, all of them without one.
fn selected(name: Option<&str>) -> Result<&'static [Application], String> {
    const ALL: &[Application] = &APPLICATIONS;
    let Some(name) = name else {
        return Ok(ALL);
    };
    ALL.iter()
        .find(|application| application.name == name)
        .map(std::slice::from_ref)
        .ok_or_else(|| format!("there is no application {name}"))
}

pub(crate) fn run(args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let args: Vec<String> = args.collect();
    let Some((out, selection)) = args.split_first() else {
        return Err(Failure {
            code: 2,
            message: "usage: xml-sec-tools sdk-consumer OUT_DIR [NAME [ARGUMENT...]]".into(),
        });
    };
    let applications = selected(selection.first().map(String::as_str))?;
    let arguments = selection.get(1..).unwrap_or_default();
    let repository = root();
    let out = create_output(&repository, Path::new(out))?;
    applications
        .iter()
        .try_for_each(|application| check(&mut System, &repository, &out, application, arguments))
}
