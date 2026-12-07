//! The two libxmlsec1 builds every artifact describes: the newest upstream
//! release, which the required checks build, and master's head, which the
//! compatibility library follows and the drift checks build. An artifact
//! records both at once; an entry present in one build only names it
//! (`only_in`), so each check regenerates its own build's side, takes the
//! other side from the committed artifact and compares the whole.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// One of the two builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Build {
    Release,
    Master,
}

impl Build {
    /// The build a command argument names: `release` or `master`.
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "release" => Ok(Self::Release),
            "master" => Ok(Self::Master),
            other => Err(format!("the build is release or master, not {other:?}")),
        }
    }

    pub(crate) const fn other(self) -> Self {
        match self {
            Self::Release => Self::Master,
            Self::Master => Self::Release,
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Master => "master",
        }
    }
}

/// The key that orders and tells entries apart: their name (a `name` or
/// `define` field), then their whole JSON text in sorted key order,
/// `only_in` aside. The order is fixed here, not by the map type: a build of
/// `serde_json` with `preserve_order` (which another workspace member can
/// switch on) keeps insertion order, and one record measured and read back
/// must give one key.
fn key(value: &Value) -> (String, String) {
    let mut value = value.clone();
    if let Value::Object(object) = &mut value {
        object.remove("only_in");
    }
    let name = ["name", "define"]
        .iter()
        .find_map(|field| value.get(field).and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned();
    (name, canonical(&value))
}

/// `value` as JSON text with every object's keys in sorted order.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(object) => {
            let mut fields: Vec<(&String, &Value)> = object.iter().collect();
            fields.sort_by(|left, right| left.0.cmp(right.0));
            let inner: Vec<String> = fields
                .into_iter()
                .map(|(name, field)| format!("{}:{}", Value::from(name.as_str()), canonical(field)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", inner.join(","))
        }
        scalar => scalar.to_string(),
    }
}

/// The entries of both builds as one list: an entry both builds have once,
/// unmarked; an entry of one build only, with `only_in` naming it. The list
/// is ordered by the entries' names and text, so it does not depend on which
/// side a check regenerated.
pub(crate) fn merge(release: Vec<Value>, master: Vec<Value>) -> Result<Vec<Value>, String> {
    let mut entries: BTreeMap<(String, String), (Value, [bool; 2])> = BTreeMap::new();
    for (index, side) in [release, master].into_iter().enumerate() {
        for entry in side {
            let slot = entries
                .entry(key(&entry))
                .or_insert_with(|| (entry.clone(), [false; 2]));
            if std::mem::replace(&mut slot.1[index], true) {
                return Err(format!("an entry appears twice in one build: {entry}"));
            }
        }
    }
    Ok(entries
        .into_values()
        .map(|(mut entry, present)| {
            let only = match present {
                [true, true] => None,
                [true, false] => Some(Build::Release),
                _ => Some(Build::Master),
            };
            if let (Some(build), Value::Object(object)) = (only, &mut entry) {
                object.insert("only_in".into(), Value::from(build.name()));
            }
            entry
        })
        .collect())
}

/// The entries `build` has among merged `entries`, without their marks.
pub(crate) fn side(entries: &[Value], build: Build) -> Result<Vec<Value>, String> {
    let mut found = Vec::new();
    for entry in entries {
        // Every measured entry is an object; anything else was not measured
        // by any build and must not pass as shared.
        if !entry.is_object() {
            return Err(format!("an artifact entry is not an object: {entry}"));
        }
        let only = match entry.get("only_in") {
            None => None,
            Some(Value::String(name)) => Some(Build::parse(name)?),
            Some(other) => return Err(format!("only_in is not a build name: {other}")),
        };
        if only.is_none_or(|only| only == build) {
            let mut entry = entry.clone();
            if let Value::Object(object) = &mut entry {
                object.remove("only_in");
            }
            found.push(entry);
        }
    }
    Ok(found)
}

/// The version each build declares, as artifacts record them.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Versions {
    pub(crate) release: String,
    pub(crate) master: String,
}

impl Versions {
    pub(crate) fn get(&self, build: Build) -> &str {
        match build {
            Build::Release => &self.release,
            Build::Master => &self.master,
        }
    }

    /// Both versions from one build's own and the other's.
    pub(crate) fn from_sides(build: Build, own: String, other: String) -> Self {
        match build {
            Build::Release => Self {
                release: own,
                master: other,
            },
            Build::Master => Self {
                release: other,
                master: own,
            },
        }
    }
}

/// The value of `field` in a committed artifact's JSON object.
pub(crate) fn field<'a>(object: &'a Map<String, Value>, field: &str) -> Result<&'a Value, String> {
    object
        .get(field)
        .ok_or_else(|| format!("the committed artifact has no {field}"))
}

#[cfg(test)]
mod tests;
