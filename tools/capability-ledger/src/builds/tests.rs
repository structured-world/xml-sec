use super::{Build, merge, side};
use serde_json::json;

#[test]
fn an_entry_of_both_builds_is_kept_once_and_one_of_a_single_build_names_it() {
    // A declaration both builds have is recorded once; one the release has
    // and master changed is recorded twice, each copy naming its build.
    let release = vec![json!({"name": "a"}), json!({"name": "b", "detail": "old"})];
    let master = vec![json!({"name": "b", "detail": "new"}), json!({"name": "a"})];
    let merged = merge(release.clone(), master.clone()).unwrap();
    assert_eq!(
        merged,
        vec![
            json!({"name": "a"}),
            json!({"name": "b", "detail": "new", "only_in": "master"}),
            json!({"name": "b", "detail": "old", "only_in": "release"}),
        ]
    );
    // Each build's side is exactly what that build has, unmarked.
    let sorted = |mut entries: Vec<serde_json::Value>| {
        entries.sort_by_key(ToString::to_string);
        entries
    };
    assert_eq!(
        sorted(side(&merged, Build::Release).unwrap()),
        sorted(release)
    );
    assert_eq!(
        sorted(side(&merged, Build::Master).unwrap()),
        sorted(master)
    );
}

#[test]
fn the_merge_does_not_depend_on_the_order_of_a_side() {
    // A check regenerates one side and reads the other back from the
    // artifact; the order either comes in must not change the result.
    let one = merge(
        vec![json!({"n": 2}), json!({"n": 1})],
        vec![json!({"n": 3}), json!({"n": 1})],
    )
    .unwrap();
    let other = merge(
        vec![json!({"n": 1}), json!({"n": 2})],
        vec![json!({"n": 1}), json!({"n": 3})],
    )
    .unwrap();
    assert_eq!(one, other);
}

#[test]
fn an_entry_twice_in_one_build_is_refused() {
    let error = merge(vec![json!({"n": 1}), json!({"n": 1})], Vec::new()).unwrap_err();
    assert!(error.contains("twice"), "{error}");
}

/// One record in another key order is the same record: the key does not
/// depend on the map type `serde_json` was built with.
#[test]
fn the_key_does_not_depend_on_the_order_of_fields() {
    let mut measured = serde_json::Map::new();
    measured.insert("size".into(), json!(40));
    measured.insert("name".into(), json!("_xmlSecKey"));
    let mut committed = serde_json::Map::new();
    committed.insert("name".into(), json!("_xmlSecKey"));
    committed.insert("size".into(), json!(40));
    assert_eq!(
        super::key(&serde_json::Value::Object(measured)),
        super::key(&serde_json::Value::Object(committed))
    );
}

/// An entry that is not an object was measured by no build.
#[test]
fn a_non_object_entry_is_refused() {
    for entry in [json!(null), json!("define"), json!(3)] {
        assert!(
            side(std::slice::from_ref(&entry), Build::Release).is_err(),
            "{entry}"
        );
    }
}

#[test]
fn a_mark_that_names_no_build_is_refused() {
    for mark in [json!("main"), json!(1), json!(null)] {
        let entries = vec![json!({"n": 1, "only_in": mark})];
        assert!(side(&entries, Build::Release).is_err(), "{mark}");
    }
}

#[test]
fn the_build_is_release_or_master() {
    assert_eq!(Build::parse("release"), Ok(Build::Release));
    assert_eq!(Build::parse("master"), Ok(Build::Master));
    for value in ["main", "Release", "", "commit"] {
        assert!(Build::parse(value).is_err(), "{value:?}");
    }
    assert_eq!(Build::Release.other(), Build::Master);
}
