//! `abi-generate` / `abi-check`: the binary baseline of the installed
//! libxmlsec1 builds. Exported symbols come from the built libraries, layouts
//! and enumerator values from a probe compiled against the installed headers,
//! and ownership from reviewed rules over the source ledger. One installation
//! is one build (its marker names it); the baseline records both builds, so
//! a run regenerates its build's side and takes the other from the committed
//! baseline, an entry of one build only naming it.

mod layout;
mod ownership;
mod symbols;
#[cfg(test)]
mod tests;

use crate::builds::{self, Build, Versions};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The installed libraries the baseline covers: the core and its OpenSSL backend.
const LIBRARIES: [&str; 2] = ["libxmlsec1", "libxmlsec1-openssl"];

#[derive(Deserialize)]
struct LedgerFile {
    upstream: Upstream,
    items: Vec<LedgerEntry>,
}

impl LedgerFile {
    /// The items `build` declares.
    fn declared_in(&self, build: Build) -> impl Iterator<Item = &LedgerEntry> {
        self.items
            .iter()
            .filter(move |item| item.only_in.is_none_or(|only| only == build))
    }

    /// The items the ownership of `build`'s exports is read from. The ledger
    /// records the exports of master's private headers but not their
    /// typedefs, so a type only the other build declares publicly
    /// (`xmlSecPtrListId`) is taken from there.
    fn ownership_of(&self, build: Build) -> impl Iterator<Item = &LedgerEntry> {
        self.declared_in(build)
            .chain(self.items.iter().filter(move |item| {
                item.kind == "typedef" && item.only_in.is_some_and(|only| only != build)
            }))
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Upstream {
    project: String,
    repository: String,
    #[serde(flatten)]
    versions: Versions,
}

/// One item of the source ledger, as far as the binary baseline reads it.
#[derive(Clone, Deserialize)]
struct LedgerEntry {
    kind: String,
    name: String,
    source: String,
    detail: String,
    #[serde(default)]
    only_in: Option<Build>,
}

/// One build's measurements.
#[derive(Serialize)]
struct Side {
    tuple: Tuple,
    libraries: Vec<symbols::Library>,
    structs: Vec<layout::Struct>,
    enums: Vec<layout::Enum>,
    functions: Vec<ownership::Function>,
}

/// What makes this baseline differ from another build: platform, data model,
/// crypto backend and the build's feature defines. Toolchain versions are not
/// part of it; the run prints them instead.
#[derive(Serialize)]
struct Tuple {
    os: &'static str,
    object_format: String,
    architecture: String,
    data_model: layout::DataModel,
    crypto: &'static str,
    defines: Vec<Define>,
}

/// One feature define of a build.
#[derive(Serialize)]
struct Define {
    define: String,
}

/// The defines of `cflags` that configure libxmlsec1 itself (`XMLSEC_*`),
/// sorted. The flags also carry its dependencies' defines (Fedora's libxml2
/// adds `WITH_GZFILEOP`), which describe the host's libxml2, not the
/// libxmlsec1 build the baseline records.
pub(crate) fn tuple_defines(cflags: &[String]) -> Vec<String> {
    let mut defines: Vec<String> = cflags
        .iter()
        .filter(|flag| flag.starts_with("-DXMLSEC_"))
        .cloned()
        .collect();
    defines.sort();
    defines
}

pub(crate) fn run(check: bool, mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut next = || args.next().map(PathBuf::from).ok_or_else(usage);
    let (ledger_path, rules_path, prefix, output) = (next()?, next()?, next()?, next()?);
    if args.next().is_some() {
        return Err(usage());
    }
    let ledger: LedgerFile = read_json(&ledger_path)?;
    let build = installed_build(&prefix, &ledger.upstream.versions)?;
    // The other build's side as committed, with the version it was measured
    // at; a first generation has none.
    let committed = match fs::read(&output) {
        Ok(bytes) => Some(
            serde_json::from_slice::<Value>(&bytes)
                .map_err(|error| format!("parse {}: {error}", output.display()))?,
        ),
        Err(error) if !check && error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("read ABI snapshot {}: {error}", output.display())),
    };
    let theirs = committed
        .as_ref()
        .map(|committed| side_of(committed, build.other()))
        .transpose()?;
    let theirs_version = committed
        .as_ref()
        .and_then(|committed| committed["upstream"][build.other().name()].as_str())
        .map(str::to_owned);
    // A check compares a baseline both builds were measured for.
    if check && theirs_version.is_none() {
        return Err(format!(
            "{} has no measured {} side; generate it on a {} installation",
            output.display(),
            build.other().name(),
            build.other().name()
        ));
    }
    let items: Vec<LedgerEntry> = ledger.declared_in(build).cloned().collect();
    // A rule unused by both builds is stale, which only a check judges: a
    // generation measures one build against the other's committed side, which
    // may predate a rule written for that build's new export, so it validates
    // the measured build's coverage alone.
    let peer = if check { theirs.as_ref() } else { None };
    let other = peer.map(|theirs| ownership::OtherBuild {
        ledger: ledger.ownership_of(build.other()).collect(),
        functions: names(theirs.get("functions"), |_| true),
        undeclared: theirs
            .get("libraries")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .flat_map(|library| {
                names(library.get("symbols"), |symbol| {
                    symbol.get("declaration").is_none()
                })
            })
            .collect(),
    });
    let cflags = configured_cflags(&prefix)?;
    let (libraries, binary) = symbols::read(&prefix.join("lib"), &items)?;
    let probe = layout::measure(&prefix, &cflags, &items)?;
    let owned: Vec<LedgerEntry> = ledger.ownership_of(build).cloned().collect();
    let functions =
        ownership::classify(&read_json(&rules_path)?, &owned, &libraries, other.as_ref())?;
    let defines = tuple_defines(&cflags)
        .into_iter()
        .map(|define| Define { define })
        .collect();
    let own = Side {
        tuple: Tuple {
            os: std::env::consts::OS,
            object_format: binary.format,
            architecture: binary.architecture,
            data_model: probe.data_model,
            crypto: "openssl",
            defines,
        },
        libraries,
        structs: probe.structs,
        enums: probe.enums,
        functions,
    };
    let own = serde_json::to_value(own).map_err(|error| error.to_string())?;
    let snapshot = snapshot(
        &ledger.upstream,
        build,
        &own,
        theirs.as_ref().zip(theirs_version.as_deref()),
    )?;
    let mut bytes = serde_json::to_vec_pretty(&snapshot).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    if check {
        let existing = fs::read(&output)
            .map_err(|error| format!("read ABI snapshot {}: {error}", output.display()))?;
        if existing != bytes {
            return Err(format!(
                "{} does not match the installed {} build; regenerate it with abi-generate and review the diff",
                output.display(),
                build.name()
            ));
        }
        return Ok(());
    }
    fs::write(&output, bytes).map_err(|error| format!("write {}: {error}", output.display()))
}

/// The lists of a side the baseline merges: the defines, every library's
/// symbols, the structures, the enumerations and the functions.
const LISTS: [&str; 3] = ["structs", "enums", "functions"];

/// One build's side of a committed baseline, without the marks.
pub(crate) fn side_of(snapshot: &Value, build: Build) -> Result<Value, String> {
    let object = snapshot
        .as_object()
        .ok_or("the ABI snapshot is not a JSON object")?;
    let list = |value: &Value, what: &str| -> Result<Value, String> {
        let entries = value
            .as_array()
            .ok_or_else(|| format!("the ABI snapshot's {what} is not a list"))?;
        Ok(Value::Array(builds::side(entries, build)?))
    };
    let mut tuple = builds::field(object, "tuple")?.clone();
    let defines = list(
        tuple.get("defines").ok_or("the ABI tuple has no defines")?,
        "defines",
    )?;
    tuple["defines"] = defines;
    let mut side = Map::new();
    side.insert("tuple".into(), tuple);
    let mut libraries = Vec::new();
    for library in builds::field(object, "libraries")?
        .as_array()
        .ok_or("the ABI snapshot's libraries are not a list")?
    {
        let mut library = library.clone();
        let symbols = list(
            library.get("symbols").ok_or("a library has no symbols")?,
            "symbols",
        )?;
        library["symbols"] = symbols;
        libraries.push(library);
    }
    side.insert("libraries".into(), Value::Array(libraries));
    for name in LISTS {
        side.insert(name.into(), list(builds::field(object, name)?, name)?);
    }
    Ok(Value::Object(side))
}

/// The baseline of `own`, measured on an installation of `build` at the
/// version `upstream` records for it, and the other build's side `theirs`
/// with the version it was measured at (none before its first measurement,
/// recorded as `null`). A kept side keeps its version until it is measured
/// again, so no measurement is labeled with a version it was not taken at.
pub(crate) fn snapshot(
    upstream: &Upstream,
    build: Build,
    own: &Value,
    theirs: Option<(&Value, &str)>,
) -> Result<Value, String> {
    let theirs_version = theirs.map(|(_, version)| version);
    let theirs = theirs.map(|(side, _)| side);
    let empty = json!({});
    let (release, master) = match (build, theirs) {
        (Build::Release, theirs) => (own, theirs.unwrap_or(&empty)),
        (Build::Master, theirs) => (theirs.unwrap_or(&empty), own),
    };
    let entries = |side: &Value, path: &[&str]| -> Vec<Value> {
        let mut value = side;
        for step in path {
            value = value.get(step).unwrap_or(&Value::Null);
        }
        value.as_array().cloned().unwrap_or_default()
    };
    // The platform and the data model belong to the runner, not to a build:
    // both builds must have been measured on the same.
    let mut tuple = own.get("tuple").cloned().ok_or("a side without a tuple")?;
    if let Some(other) = theirs.and_then(|theirs| theirs.get("tuple")) {
        for scalar in [
            "os",
            "object_format",
            "architecture",
            "data_model",
            "crypto",
        ] {
            if tuple.get(scalar) != other.get(scalar) {
                return Err(format!(
                    "the two builds were measured on different tuples: {scalar}"
                ));
            }
        }
    }
    tuple["defines"] = Value::Array(builds::merge(
        entries(release, &["tuple", "defines"]),
        entries(master, &["tuple", "defines"]),
    )?);
    let mut libraries = Vec::new();
    for name in LIBRARIES {
        let symbols = |side: &Value| -> Vec<Value> {
            entries(side, &["libraries"])
                .into_iter()
                .find(|library| library.get("name") == Some(&Value::from(name)))
                .and_then(|library| library.get("symbols").cloned())
                .and_then(|symbols| symbols.as_array().cloned())
                .unwrap_or_default()
        };
        libraries.push(json!({
            "name": name,
            "symbols": builds::merge(symbols(release), symbols(master))?,
        }));
    }
    let mut snapshot = Map::new();
    snapshot.insert("schema_version".into(), json!(2));
    let mut recorded = serde_json::to_value(upstream).map_err(|error| error.to_string())?;
    recorded[build.other().name()] = theirs_version.map_or(Value::Null, Value::from);
    snapshot.insert("upstream".into(), recorded);
    snapshot.insert(
        "generated_by".into(),
        json!("xml-sec-capability-ledger abi-generate"),
    );
    snapshot.insert("tuple".into(), tuple);
    snapshot.insert("libraries".into(), Value::Array(libraries));
    for name in LISTS {
        snapshot.insert(
            name.into(),
            Value::Array(builds::merge(
                entries(release, &[name]),
                entries(master, &[name]),
            )?),
        );
    }
    Ok(Value::Object(snapshot))
}

/// The `name`s of the entries of a list in a baseline side that `wanted`
/// accepts.
fn names(
    list: Option<&Value>,
    wanted: impl Fn(&Value) -> bool,
) -> std::collections::BTreeSet<String> {
    list.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| wanted(entry))
        .filter_map(|entry| entry.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

fn usage() -> String {
    "usage: xml-sec-capability-ledger <abi-generate|abi-check> <ledger.json> <ownership-rules.json> <xmlsec1-prefix> <snapshot.json>".into()
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("parse {}: {error}", path.display()))
}

/// The build the installation under `prefix` is, which must declare the
/// version the ledger records for it; the installer records the commit,
/// version and build beside the build, and the run prints the commit.
fn installed_build(prefix: &Path, versions: &Versions) -> Result<Build, String> {
    let marker = prefix.join(".xmlsec-source");
    let recorded = fs::read_to_string(&marker)
        .map_err(|error| format!("read {}: {error}", marker.display()))?;
    let lines: Vec<&str> = recorded.lines().collect();
    let [commit, version, _openssl, recorded_build] = lines.as_slice() else {
        return Err(format!(
            "{} names no commit, version, OpenSSL and build",
            marker.display()
        ));
    };
    let build = Build::parse(recorded_build).map_err(|error| {
        format!(
            "{} is not a release or master build ({error}); install it with XMLSEC1_REVISION=release or master",
            prefix.display()
        )
    })?;
    let expected = versions.get(build);
    if *version != expected {
        return Err(format!(
            "{} is xmlsec1 {version}, the ledger describes {} {expected}",
            prefix.display(),
            build.name()
        ));
    }
    eprintln!(
        "xmlsec1 {version} ({}) built from upstream {commit}",
        build.name()
    );
    Ok(build)
}

/// The compiler flags the installation gives its consumers, generic (no crypto
/// backend selected), so the probe sees exactly the configured layouts.
fn configured_cflags(prefix: &Path) -> Result<Vec<String>, String> {
    let config = prefix.join("bin/xmlsec1-config");
    let output = Command::new(&config)
        .arg("--cflags")
        .output()
        .map_err(|error| format!("run {}: {error}", config.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} --cflags failed: {}",
            config.display(),
            output.status
        ));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| format!("{} --cflags printed non-UTF-8", config.display()))?;
    Ok(text.split_whitespace().map(str::to_owned).collect())
}
