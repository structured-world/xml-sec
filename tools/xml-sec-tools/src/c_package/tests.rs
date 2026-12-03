use super::*;

const MANIFEST: &str = r#"[package]
name = "x"

[package.metadata.capi.library]
name = "x-rs"
version = "1.0.0"

# Kept by the rewrite.
[package.metadata.capi.pkg_config]
version = "1.0.0"
cflags = "-DA=1 -D__F__=__func__ -Iextra"
"#;

#[test]
fn consumer_defines_are_the_d_flags_of_the_configured_cflags() {
    // An include path in the configuration is the installation's, not a
    // define the C checks compile with.
    assert_eq!(
        consumer_defines(MANIFEST).unwrap(),
        ["-DA=1", "-D__F__=__func__"]
    );
    assert_eq!(
        consumer_cflags(MANIFEST).unwrap().as_deref(),
        Some("-DA=1 -D__F__=__func__ -Iextra")
    );
}

#[test]
fn no_pkg_config_table_means_no_flags() {
    let manifest = "[package]\nname = \"x\"\n";
    assert_eq!(consumer_cflags(manifest).unwrap(), None);
    assert_eq!(consumer_defines(manifest).unwrap(), Vec::<String>::new());
}

#[test]
fn a_non_string_cflags_is_refused() {
    let manifest = "[package.metadata.capi.pkg_config]\ncflags = 1\n";
    assert!(consumer_cflags(manifest).is_err());
    assert!(consumer_cflags("not = [toml").is_err());
}

#[test]
fn the_version_is_set_in_both_tables_and_nothing_else_changes() {
    let updated = versioned_manifest(MANIFEST, (1, 3, 15)).unwrap();
    assert_eq!(
        updated,
        MANIFEST.replace("version = \"1.0.0\"", "version = \"1.3.15\"")
    );
    // A manifest without the tables has no version to keep in step.
    assert!(versioned_manifest("[package]\nname = \"x\"\n", (1, 0, 0)).is_err());
}

#[test]
fn the_real_manifest_carries_the_defines_and_the_version() {
    let manifest = xmlsec1_manifest().unwrap();
    assert!(
        consumer_defines(&manifest)
            .unwrap()
            .contains(&"-DXMLSEC_CRYPTO_DYNAMIC_LOADING=1".to_owned())
    );
    // Rewriting with its own version changes nothing.
    let document = parse(&manifest).unwrap();
    let version = capi_table(&document, "library").unwrap()["version"]
        .as_str()
        .unwrap()
        .to_owned();
    let parts: Vec<u32> = version
        .split('.')
        .map(|part| part.parse().unwrap())
        .collect();
    assert_eq!(
        versioned_manifest(&manifest, (parts[0], parts[1], parts[2])).unwrap(),
        manifest
    );
}
