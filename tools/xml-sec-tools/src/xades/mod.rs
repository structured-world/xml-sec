//! `xades ACTION`: the `XAdES` interoperability corpus. Synthetic signed inputs
//! are verified by xml-sec, libxmlsec1 and EU DSS, and every canonical octet
//! vector is compared with the independently captured goldens.

use crate::repo::Failure;
use process::{DEADLINE, Logged};
use serde_json::{Map, Value, json};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

pub(crate) mod asic;
pub(crate) mod augmentation;
pub(crate) mod binding;
pub(crate) mod catalogue;
pub(crate) mod check;
pub(crate) mod corpus;
pub(crate) mod creation;
pub(crate) mod dss;
pub(crate) mod fixtures;
pub(crate) mod levels;
pub(crate) mod lifecycle;
pub(crate) mod package;
pub(crate) mod process;
pub(crate) mod ts101903;
pub(crate) mod upstream;
pub(crate) mod xml;

#[cfg(test)]
mod tests;

pub(crate) const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub(crate) const F2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
pub(crate) const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub(crate) const C11: &str = "http://www.w3.org/2006/12/xml-c14n11";
pub(crate) const SP: &str = "http://uri.etsi.org/01903/v1.3.2#";

/// One command line from mixed string and path parts.
pub(crate) fn line(parts: &[&dyn AsRef<OsStr>]) -> Vec<OsString> {
    parts.iter().map(|part| part.as_ref().to_owned()).collect()
}

/// The Cargo profile a probe is built in: qualification runs the development
/// build, measurements the optimized one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Build {
    Dev,
    Release,
}

/// The repository, its corpus and the native oracle every action runs against.
pub(crate) struct Corpus {
    pub(crate) root: PathBuf,
    pub(crate) xmlsec: OsString,
    /// The OpenSSL that issues every PKI and token: certificate validity
    /// options need OpenSSL 3.4 or later, which the provisioned oracle has and
    /// a distribution's may not.
    pub(crate) openssl: OsString,
    /// Whether the oracle refuses an empty digest input unless
    /// `--allow-empty-input` asks for it, as libxmlsec1 does from 1.3.14
    /// (master); the 1.3.13 release accepts it and does not know the option.
    /// Asked of the oracle the first time an oracle command is built, so an
    /// action that runs no oracle never starts it.
    pub(crate) refuses_empty_input: std::sync::OnceLock<bool>,
}

/// The `(major, minor, patch)` of an `xmlsec1 --version` report.
fn parse_version(report: &str) -> Option<(u32, u32, u32)> {
    let mut parts = report.split_whitespace().nth(1)?.split('.');
    let mut next = || parts.next()?.parse::<u32>().ok();
    Some((next()?, next()?, next()?))
}

impl Corpus {
    /// The checkout's corpus with `XMLSEC1_BIN` and `OPENSSL_BIN`, or
    /// `xmlsec1` and `openssl` from `PATH`.
    pub(crate) fn from_env() -> Self {
        let binary = |variable: &str, default: &str| {
            std::env::var_os(variable)
                .filter(|binary| !binary.is_empty())
                .unwrap_or_else(|| default.into())
        };
        Self {
            root: crate::repo::root(),
            xmlsec: binary("XMLSEC1_BIN", "xmlsec1"),
            openssl: binary("OPENSSL_BIN", "openssl"),
            refuses_empty_input: std::sync::OnceLock::new(),
        }
    }

    /// Whether the oracle refuses an empty digest input by default: its
    /// version, asked once through the same deadline-bounded runner and from
    /// the same directory as every oracle command. An oracle that cannot
    /// report one is taken for the release; its own commands then fail.
    fn refuses_empty_input(&self) -> bool {
        *self.refuses_empty_input.get_or_init(|| {
            // A directory of its own, kept until the probe has read its log,
            // so no earlier run's file can stand in the way.
            let Ok(logs) = tempfile::tempdir() else {
                return false;
            };
            self.command(
                &line(&[&self.xmlsec, &"--version"]),
                &logs.path().join("xmlsec1-version"),
            )
            .ok()
            .filter(Logged::success)
            .and_then(|version| parse_version(&String::from_utf8_lossy(&version.stdout)))
            .is_some_and(|version| version >= (1, 3, 14))
        })
    }

    pub(crate) fn package(&self) -> PathBuf {
        self.root.join("interop/xades")
    }

    /// Runs a logged command from the repository root.
    pub(crate) fn command(&self, args: &[OsString], log: &Path) -> Result<Logged, String> {
        process::run(args, log, &self.root, &[], DEADLINE)
    }

    /// Runs a logged command that must succeed.
    pub(crate) fn require(&self, args: &[OsString], log: &Path) -> Result<Logged, String> {
        let result = self.command(args, log)?;
        if result.success() {
            Ok(result)
        } else {
            Err(format!(
                "failed ({}): inspect {}",
                result
                    .code
                    .map_or_else(|| "signal".into(), |code| code.to_string()),
                log.display()
            ))
        }
    }

    /// Arguments of the native oracle for `--sign` or `--verify`.
    pub(crate) fn oracle_args(&self, action: &str) -> Vec<OsString> {
        let mut args = line(&[
            &self.xmlsec,
            &action,
            &"--enabled-reference-uris",
            &"empty,same-doc",
            &"--enabled-retrieval-method-uris",
            &"empty,same-doc",
            &"--enabled-key-info-reference-uris",
            &"empty,same-doc",
            &"--id-attr:Id",
            &format!("{DS}:Signature"),
            &"--id-attr:Id",
            &format!("{SP}:SignedProperties"),
            &"--id-attr:Id",
            &"Data",
            &"--id-attr:Id",
            &"Outside",
        ]);
        // The corpus judges XMLDSig validity, under which the digest of an
        // empty node set is defined (XMLDSig 1.1 section 4.4.3.2); master
        // refuses empty digest input unless asked, as an xml-sec policy can.
        if self.refuses_empty_input() {
            args.push("--allow-empty-input".into());
        }
        if action == "--verify" {
            args.extend(line(&[
                &"--trusted-der",
                &self.package().join("fixtures/baseline/root.der"),
                &"--verification-gmt-time",
                &"2027-01-15 08:00:00",
                &"--store-references",
                &"--store-signatures",
                &"--print-debug",
                &"--verbose",
            ]));
        }
        args
    }

    /// Builds the Rust probe and returns the executable Cargo reported for
    /// this build, never a guessed default target path.
    pub(crate) fn build_probe(&self, log: &Path) -> Result<PathBuf, String> {
        self.build_example("interop_probe", &[], Build::Dev, log)
    }

    /// Builds the adapter's example `name` with `features` in `build` and
    /// returns its executable as Cargo reported it.
    pub(crate) fn build_example(
        &self,
        name: &str,
        features: &[&str],
        build: Build,
        log: &Path,
    ) -> Result<PathBuf, String> {
        let mut args = line(&[&"cargo", &"build", &"-p", &"xml-sec-xades"]);
        if build == Build::Release {
            args.push("--release".into());
        }
        if !features.is_empty() {
            args.extend(line(&[&"--features", &features.join(",")]));
        }
        args.extend(line(&[
            &"--example",
            &name,
            &"--message-format=json-render-diagnostics",
        ]));
        let build = self.command(&args, log)?;
        if !build.success() {
            return Err(format!(
                "{name} build failed; inspect {}.stderr",
                log.display()
            ));
        }
        probe_executable(&build.stdout, name, log)
    }
}

/// The one executable of example `name` in Cargo's build messages. Build
/// scripts may also print plain lines; library artifacts have no executable.
/// <https://doc.rust-lang.org/cargo/reference/external-tools.html#json-messages>
pub(crate) fn probe_executable(messages: &[u8], name: &str, log: &Path) -> Result<PathBuf, String> {
    let ambiguous = || {
        format!(
            "probe build must report exactly one example executable; inspect {}.stdout",
            log.display()
        )
    };
    let mut binary = None;
    for message in messages.split(|byte| *byte == b'\n') {
        if !message.starts_with(b"{") {
            continue;
        }
        let message: Value = serde_json::from_slice(message).map_err(|error| error.to_string())?;
        let target = &message["target"];
        let example = target["kind"]
            .as_array()
            .is_some_and(|kinds| kinds.iter().any(|kind| kind == "example"));
        let Some(executable) = message["executable"].as_str() else {
            continue;
        };
        if message["reason"] != "compiler-artifact" || target["name"] != name || !example {
            continue;
        }
        if binary.replace(PathBuf::from(executable)).is_some() {
            return Err(ambiguous());
        }
    }
    binary.ok_or_else(ambiguous)
}

/// SHA-256 of `data`, as hex.
pub(crate) fn digest(data: &[u8]) -> String {
    crate::security_corpus::sha256(data)
}

/// Lowercase hex of `data`.
pub(crate) fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(data.len() * 2);
    for byte in data {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

/// Byte comparison of two octet vectors with the first difference and its
/// surrounding context, distinguishing a changed byte from a matching prefix.
pub(crate) fn compare(expected: &[u8], actual: &[u8]) -> Map<String, Value> {
    let first = expected
        .iter()
        .zip(actual)
        .position(|(left, right)| left != right)
        .or_else(|| (expected.len() != actual.len()).then(|| expected.len().min(actual.len())));
    let context = |data: &[u8]| {
        first.map(|first| {
            // The context window is clamped at the start of the buffer.
            let start = first.saturating_sub(24);
            hex(&data[start.min(data.len())..(first + 25).min(data.len())])
        })
    };
    let mut result = Map::new();
    let status = if first.is_none() {
        "verified"
    } else {
        "failed"
    };
    result.insert("status".into(), status.into());
    result.insert("first_different_byte".into(), first.into());
    result.insert("expected_length".into(), expected.len().into());
    result.insert("actual_length".into(), actual.len().into());
    result.insert("expected_sha256".into(), digest(expected).into());
    result.insert("actual_sha256".into(), digest(actual).into());
    result.insert("expected_context_hex".into(), context(expected).into());
    result.insert("actual_context_hex".into(), context(actual).into());
    result
}

/// One buffer of libxmlsec1's `DebugHexDump` output (1.3.12/1.3.13), which is
/// hex, not XML text. A zero-allocation empty buffer is omitted by the dump,
/// so absence is `None`, never an implicit empty buffer.
/// <https://github.com/lsh123/xmlsec/blob/1.3.12/src/xmldsig.c>
/// The canonical `SignedInfo` bytes of an oracle's `--print-debug` output:
/// libxmlsec1 master labels the buffer `PreSign data`, its 1.3.13 release
/// `PreSigned data`.
pub(crate) fn signed_info_buffer(stdout: &[u8]) -> Result<Option<Vec<u8>>, String> {
    match debug_buffer(stdout, "PreSign")? {
        Some(data) => Ok(Some(data)),
        None => debug_buffer(stdout, "PreSigned"),
    }
}

pub(crate) fn debug_buffer(block: &[u8], kind: &str) -> Result<Option<Vec<u8>>, String> {
    let kind = regex::escape(kind);
    let pattern = regex::bytes::Regex::new(&format!(
        r"(?s)== {kind} data - start buffer:\n(.*?)\n== {kind} data - end buffer"
    ))
    .map_err(|error| error.to_string())?;
    let Some(found) = pattern.captures(block) else {
        return Ok(None);
    };
    let digits: Vec<u8> = found[1]
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if !digits.len().is_multiple_of(2) {
        return Err("odd number of hex digits in a debug buffer".into());
    }
    digits
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| "non-hex content in a debug buffer".to_owned())
        })
        .collect::<Result<Vec<u8>, String>>()
        .map(Some)
}

/// Dependency names, versions and features without Cargo's absolute package IDs.
pub(crate) fn resolved_versions(metadata: &Value) -> Result<Value, String> {
    let nodes: Map<String, Value> = metadata["resolve"]["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|node| Some((node["id"].as_str()?.to_owned(), node["features"].clone())))
        .collect();
    let mut packages = Vec::new();
    for package in metadata["packages"].as_array().into_iter().flatten() {
        let id = package["id"].as_str().unwrap_or_default();
        let features = nodes
            .get(id)
            .ok_or_else(|| format!("package {id} is not in the resolved graph"))?;
        packages.push(
            json!({ "name": package["name"], "version": package["version"], "features": features }),
        );
    }
    packages.sort_by(|left, right| {
        let key = |item: &Value| {
            (
                item["name"].as_str().map(str::to_owned),
                item["version"].as_str().map(str::to_owned),
            )
        };
        key(left).cmp(&key(right))
    });
    Ok(Value::Array(packages))
}

/// Writes JSON with two-space indentation and a final newline.
pub(crate) fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|error| error.to_string())?;
    std::fs::write(path, text + "\n").map_err(|error| format!("write {}: {error}", path.display()))
}

/// Reads a file as bytes.
pub(crate) fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))
}

/// Writes bytes to a file.
pub(crate) fn write(path: &Path, data: impl AsRef<[u8]>) -> Result<(), String> {
    std::fs::write(path, data).map_err(|error| format!("write {}: {error}", path.display()))
}

/// An absolute form of a command-line path, which need not exist yet.
pub(crate) fn absolute(path: &str) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|error| format!("{path}: {error}"))
}

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let usage = "usage: xades asic|asic-verify|check|corpus|creation|dss|dss-catalogue|dss-corpus|binding|fixtures|levels|lifecycle|package ...";
    let action = args.next().ok_or(usage)?;
    let args: Vec<String> = args.collect();
    let corpus = Corpus::from_env();
    match action.as_str() {
        "asic" => asic::run(&corpus, &args),
        "asic-verify" => asic::run_verify(&corpus, &args),
        "check" => check::run(&corpus, &args),
        "corpus" => corpus::run(&corpus, &args),
        "creation" => creation::run(&corpus, &args),
        "dss" => dss::run(&corpus, &args),
        "dss-catalogue" => catalogue::run(&corpus, &args),
        "dss-corpus" => upstream::run(&corpus, &args),
        "binding" => binding::run(&corpus, &args),
        "fixtures" => fixtures::run(&corpus, &args),
        "levels" => levels::run(&corpus, &args),
        "lifecycle" => lifecycle::run(&corpus, &args),
        "package" => package::run(&corpus, &args),
        _ => Err(usage.into()),
    }
}
