//! The C package metadata of a crate manifest (`[package.metadata.capi]`),
//! which cargo-c installs from and the repository's C checks read: one source
//! for the defines a consumer compiles with and for the package version.

use toml_edit::{DocumentMut, Item, Table, value};

/// The manifest of the libxmlsec1-compatible library.
pub(crate) const XMLSEC1_MANIFEST: &str = "crates/xml-sec-xmlsec1/Cargo.toml";

fn parse(manifest: &str) -> Result<DocumentMut, String> {
    manifest
        .parse::<DocumentMut>()
        .map_err(|error| format!("parse the manifest: {error}"))
}

fn capi_table<'a>(document: &'a DocumentMut, name: &str) -> Result<&'a Table, String> {
    document
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("capi"))
        .and_then(|capi| capi.get(name))
        .and_then(Item::as_table)
        .ok_or_else(|| format!("the manifest has no [package.metadata.capi.{name}] table"))
}

/// The configured pkg-config `Cflags` addition, if any.
pub(crate) fn consumer_cflags(manifest: &str) -> Result<Option<String>, String> {
    let document = parse(manifest)?;
    let Ok(pkg_config) = capi_table(&document, "pkg_config") else {
        return Ok(None);
    };
    match pkg_config.get("cflags") {
        None => Ok(None),
        Some(item) => item
            .as_str()
            .map(|flags| Some(flags.to_owned()))
            .ok_or_else(|| "pkg_config.cflags is not a string".to_owned()),
    }
}

/// The `-D` flags a consumer of the library compiles with.
pub(crate) fn consumer_defines(manifest: &str) -> Result<Vec<String>, String> {
    Ok(consumer_cflags(manifest)?
        .unwrap_or_default()
        .split_whitespace()
        .filter(|flag| flag.starts_with("-D"))
        .map(str::to_owned)
        .collect())
}

/// The manifest with the library and pkg-config versions set to `version`,
/// the rest of its text unchanged.
pub(crate) fn versioned_manifest(
    manifest: &str,
    (major, minor, subminor): (u32, u32, u32),
) -> Result<String, String> {
    let mut document = parse(manifest)?;
    let version = format!("{major}.{minor}.{subminor}");
    for name in ["library", "pkg_config"] {
        capi_table(&document, name)?;
        document["package"]["metadata"]["capi"][name]["version"] = value(version.as_str());
    }
    Ok(document.to_string())
}

/// The libxmlsec1-compatible library's manifest.
pub(crate) fn xmlsec1_manifest() -> Result<String, String> {
    std::fs::read_to_string(crate::repo::root().join(XMLSEC1_MANIFEST))
        .map_err(|error| format!("read {XMLSEC1_MANIFEST}: {error}"))
}

#[cfg(test)]
mod tests;
