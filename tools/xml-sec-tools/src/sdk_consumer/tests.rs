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

/// Checks `graph` as one whose every package is built.
fn check(graph: &Value, application: &Application) -> Result<(), String> {
    let packages = graph["packages"].as_array().unwrap();
    let built = packages
        .iter()
        .map(|package| format!("{} v1.0.0\n", package["name"].as_str().unwrap()));
    check_graph(graph, &built.collect::<String>(), application)
}

#[test]
fn the_stated_graphs_are_accepted() {
    for application in &APPLICATIONS {
        check(&graph(application, &[]), application).unwrap();
    }
}

#[test]
fn an_optional_package_nothing_turns_on_is_not_in_the_graph() {
    let [.., jws] = &APPLICATIONS;
    let listed = graph(jws, &[package("xml-sec", None, &[])]);
    let built = "application v0.0.0 (/new)\nstructured-signature v0.1.0 (/checkout/sdk)\n";
    check_graph(&listed, built, jws).unwrap();
    // Without the SDK itself there is nothing to check.
    let error = check_graph(&listed, "application v0.0.0 (/new)\n", jws).unwrap_err();
    assert!(error.contains("the graph holds []"), "{error}");
}

#[test]
fn an_xml_package_without_default_features_is_refused() {
    let [_, format, jws] = &APPLICATIONS;
    for application in [format, jws] {
        // A published one is no less there than that of the checkout.
        for source in [None, Some(CRATES_IO)] {
            for name in ["xml-sec", "xml-sec-xades", "xml-sec-xslt"] {
                let extra = package(name, source, &[]);
                let error = check(&graph(application, &[extra]), application).unwrap_err();
                assert!(error.contains(name), "{error}");
            }
        }
    }
}

#[test]
fn a_package_of_the_checkout_is_not_taken_from_the_registry() {
    let [validation, ..] = &APPLICATIONS;
    let mut graph = graph(validation, &[]);
    let packages = graph["packages"].as_array_mut().unwrap();
    let core = packages.iter_mut().find(|one| one["name"] == "xml-sec");
    core.unwrap()["source"] = CRATES_IO.into();
    let error = check(&graph, validation).unwrap_err();
    assert!(error.contains("xml-sec comes from"), "{error}");
}

#[test]
fn another_package_or_source_is_refused() {
    let [validation, ..] = &APPLICATIONS;
    for (extra, named) in [
        (package("xml-sec-xslt", None, &[]), "xml-sec-xslt"),
        (
            package("fork", Some("git+https://example.org/fork"), &[]),
            "fork",
        ),
    ] {
        let error = check(&graph(validation, &[extra]), validation).unwrap_err();
        assert!(error.contains(named), "{error}");
    }
}

#[test]
fn an_xml_package_that_knows_the_sdk_is_refused() {
    let [validation, ..] = &APPLICATIONS;
    let mut graph = graph(validation, &[]);
    let packages = graph["packages"].as_array_mut().unwrap();
    let core = packages.iter_mut().find(|one| one["name"] == "xml-sec");
    core.unwrap()["dependencies"] = json!([{ "name": SDK.0 }]);
    let error = check(&graph, validation).unwrap_err();
    assert_eq!(error, "xml-sec depends on the SDK");
}

#[test]
fn an_application_names_the_sdk_and_what_it_uses_itself() {
    let out = tempfile::tempdir().unwrap();
    let checkout = crate::repo::root();
    let (_, package) = SDK;
    let path = checkout.join(package);
    for application in &APPLICATIONS {
        let directory = out.path().join(application.name);
        write(application, &checkout, &directory).unwrap();
        let text = std::fs::read_to_string(directory.join("Cargo.toml")).unwrap();
        let manifest: toml_edit::DocumentMut = text.parse().unwrap();
        let dependencies = manifest["dependencies"].as_table().unwrap();
        assert_eq!(dependencies.len(), 1 + application.dependencies.len());
        for name in application.dependencies {
            // An application has no optional dependencies, and takes these
            // from the registry.
            let stated = &dependencies[name];
            assert!(stated.get("optional").is_none(), "{name}: {stated}");
            assert!(stated.get("path").is_none(), "{name}: {stated}");
        }
        let sdk = &dependencies[SDK.0];
        let features = sdk["features"].as_array().unwrap();
        let features: Vec<_> = features.iter().map(|name| name.as_str().unwrap()).collect();
        assert_eq!(features, application.features);
        assert_eq!(sdk["path"].as_str(), path.to_str());
        assert_eq!(
            sdk["default-features"].as_bool(),
            Some(application.default_features)
        );
    }
}
