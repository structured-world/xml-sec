//! What the graph of an application may hold. The applications themselves are
//! built and run by the command, with the real Cargo.

use super::{APPLICATIONS, Application, CRATES_IO, SDK, check_graph, selected, write};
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
    let registry = application.dependencies.iter();
    packages.extend(registry.map(|name| package(name, Some(CRATES_IO), &[])));
    packages.extend_from_slice(extra);
    json!({ "packages": packages })
}

/// The package list of Cargo for `graph`, every package of which is built.
fn built(graph: &Value) -> String {
    let packages = graph["packages"].as_array().unwrap();
    let lines = packages
        .iter()
        .map(|package| format!("{} v1.0.0", package["name"].as_str().unwrap()));
    lines.collect::<Vec<_>>().join("\n")
}

fn check(graph: &Value, application: &Application) -> Result<(), String> {
    check_graph(graph, &built(graph), application)
}

fn application(name: &str) -> &'static Application {
    let [application] = selected(Some(name)).unwrap() else {
        panic!("{name} is one application");
    };
    application
}

#[test]
fn an_application_is_selected_by_name() {
    assert_eq!(selected(None).unwrap().len(), APPLICATIONS.len());
    assert_eq!(application("cades").name, "cades");
    let Err(error) = selected(Some("pades")) else {
        panic!("there is none");
    };
    assert_eq!(error, "there is no application pades");
}

#[test]
fn the_stated_graphs_are_accepted() {
    for application in &APPLICATIONS {
        check(&graph(application, &[]), application).unwrap();
    }
}

#[test]
fn an_optional_package_nothing_turns_on_is_not_in_the_graph() {
    let jws = application("jws");
    let stated = graph(jws, &[]);
    let listed = graph(jws, &[package("xml-sec", None, &[])]);
    check_graph(&listed, &built(&stated), jws).unwrap();
}

/// A list without the program's own packages is no evidence about its graph.
#[test]
fn a_graph_without_the_stated_packages_is_refused() {
    let only_the_program = "application v0.0.0 (/new)\n";
    for (name, missing) in [
        ("format", "the graph holds []"),
        ("cades", "aws-lc-rs is not built"),
    ] {
        let application = application(name);
        let listed = graph(application, &[]);
        let error = check_graph(&listed, only_the_program, application).unwrap_err();
        assert!(error.contains(missing), "{error}");
    }
}

#[test]
fn an_xml_package_without_default_features_is_refused() {
    for application in ["format", "jws", "cades"].map(application) {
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
fn a_package_of_another_format_is_refused() {
    let cades = application("cades");
    for name in ["structured-pades", "structured-xades"] {
        let extra = package(name, Some(CRATES_IO), &[]);
        let error = check(&graph(cades, &[extra]), cades).unwrap_err();
        assert_eq!(error, format!("cades: the graph holds {name}"));
    }
}

#[test]
fn a_package_of_the_checkout_is_not_taken_from_the_registry() {
    let validation = application("validation");
    let mut graph = graph(validation, &[]);
    let packages = graph["packages"].as_array_mut().unwrap();
    let core = packages.iter_mut().find(|one| one["name"] == "xml-sec");
    core.unwrap()["source"] = CRATES_IO.into();
    let error = check(&graph, validation).unwrap_err();
    assert!(error.contains("xml-sec comes from"), "{error}");
}

#[test]
fn another_package_or_source_is_refused() {
    let validation = application("validation");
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
    let validation = application("validation");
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
        let taken = usize::from(application.sdk.is_some());
        assert_eq!(dependencies.len(), taken + application.dependencies.len());
        for name in application.dependencies {
            // An application has no optional dependencies, and takes these
            // from the registry.
            let stated = &dependencies[name];
            assert!(stated.get("optional").is_none(), "{name}: {stated}");
            assert!(stated.get("path").is_none(), "{name}: {stated}");
        }
        let Some(selection) = &application.sdk else {
            continue;
        };
        let sdk = &dependencies[SDK.0];
        let features = sdk["features"].as_array().unwrap();
        let features: Vec<_> = features.iter().map(|name| name.as_str().unwrap()).collect();
        assert_eq!(features, selection.features);
        assert_eq!(sdk["path"].as_str(), path.to_str());
        assert_eq!(
            sdk["default-features"].as_bool(),
            Some(selection.default_features)
        );
    }
}
