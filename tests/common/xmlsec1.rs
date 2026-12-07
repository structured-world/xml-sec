use std::ffi::OsString;
use std::process::Command;

pub const REQUIRED_VERSION: (u16, u16, u16) = (1, 3, 13);

pub fn skip_reason() -> String {
    let (major, minor, patch) = REQUIRED_VERSION;
    format!(
        "skipping xmlsec1 interoperability test: xmlsec1 >= {major}.{minor}.{patch} is not installed"
    )
}

pub fn command() -> Command {
    let binary = std::env::var_os("XMLSEC1_BIN").unwrap_or_else(|| OsString::from("xmlsec1"));
    Command::new(binary)
}

/// The `(major, minor, patch)` of an `xmlsec1 --version` report, `None` for
/// anything else.
fn parse_version(version: &str) -> Option<(u16, u16, u16)> {
    let mut tokens = version.split_whitespace();
    if tokens.next() != Some("xmlsec1") {
        return None;
    }
    let mut components = tokens.next()?.split('.');
    let mut next = || components.next()?.parse::<u16>().ok();
    let parsed = (next()?, next()?, next()?);
    components.next().is_none().then_some(parsed)
}

pub fn version_supports_interop(version: &str) -> bool {
    parse_version(version).is_some_and(|parsed| parsed >= REQUIRED_VERSION)
}

/// Whether the installed oracle runs and has behavior libxmlsec1 added in
/// `since`: master carries the version of its next release, so a feature
/// master added after the newest release is present in master's oracle and
/// absent from the release's.
pub fn has_since(since: (u16, u16, u16)) -> bool {
    let Ok(output) = command().arg("--version").output() else {
        return false;
    };
    let Ok(report) = std::str::from_utf8(&output.stdout) else {
        return false;
    };
    output.status.success()
        && version_supports_interop(report)
        && parse_version(report).is_some_and(|parsed| parsed >= since)
}

pub fn is_available() -> bool {
    has_since(REQUIRED_VERSION)
}
