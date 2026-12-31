//! What the graph of an application may hold. The applications themselves are
//! built and run by the command, with the real Cargo.

use super::{APPLICATIONS, Application, CRATES_IO, SDK, check_graph, write};
use serde_json::{Value, json};

fn package(name: &str, source: Option<&str>, dependencies: &[&str]) -> Value {
    let dependencies: Vec<Value> = dependencies
        .iter()
        .map(|name| json!({ "name": name }))
        .collect();
    json!({ "name": name, "source": source, "dependencies": dependencies })
}

/// The expected graph of `application` with `extra` packages.
fn graph(application: &Application, extra: &[Value]) -> Value {
    let mut packages = vec![package("application", None, &[])];
    packages.extend(application.own.iter().map(|name| package(name, None, &[])));
    packages.push(package("structured-cms", Some(CRATES_IO), &[]));
    packages.extend_from_slice(extra);
    json!({ "packages": packages })
}

#[test]
fn the_stated_graphs_are_accepted() {
    for application in &APPLICATIONS {
        check_graph(&graph(application, &[]), application).unwrap();
    }
}

#[test]
fn a_built_in_format_without_default_features_is_refused() {
    let [_, format] = &APPLICATIONS;
    let extra = package("xml-sec-xades", None, &[]);
    let error = check_graph(&graph(format, &[extra]), format).unwrap_err();
    assert!(error.contains("xml-sec-xades"), "{error}");
}

#[test]
fn another_package_or_source_is_refused() {
    let [validation, _] = &APPLICATIONS;
    for (extra, named) in [
        (package("xml-sec-xslt", None, &[]), "xml-sec-xslt"),
        (
            package("fork", Some("git+https://example.org/fork"), &[]),
            "fork",
        ),
    ] {
        let error = check_graph(&graph(validation, &[extra]), validation).unwrap_err();
        assert!(error.contains(named), "{error}");
    }
}

#[test]
fn an_xml_package_that_knows_the_sdk_is_refused() {
    let [validation, _] = &APPLICATIONS;
    let mut graph = graph(validation, &[]);
    let packages = graph["packages"].as_array_mut().unwrap();
    let core = packages.iter_mut().find(|one| one["name"] == "xml-sec");
    core.unwrap()["dependencies"] = json!([{ "name": SDK.0 }]);
    let error = check_graph(&graph, validation).unwrap_err();
    assert_eq!(error, "xml-sec depends on the SDK");
}

#[test]
fn an_application_names_one_dependency() {
    let out = tempfile::tempdir().unwrap();
    for application in &APPLICATIONS {
        let directory = out.path().join(application.name);
        write(application, std::path::Path::new("/checkout"), &directory).unwrap();
        let text = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
        let manifest: toml_edit::DocumentMut = text.parse().unwrap();
        let dependencies = manifest["dependencies"].as_table().unwrap();
        assert_eq!(dependencies.len(), 1);
        let sdk = &dependencies[SDK.0];
        assert_eq!(sdk["path"].as_str(), Some("/checkout/sdk"));
        assert_eq!(
            sdk["default-features"].as_bool(),
            Some(application.default_features)
        );
    }
}
