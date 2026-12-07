//! `oracle-revisions release|main`: the upstream revisions the libxmlsec1,
//! libxslt and OpenSSL oracles are built from, resolved when the command
//! runs, printed as `name=value` lines for a CI step's outputs. Each oracle
//! is built twice: from its newest release, which gates a merge, and from its
//! main head, which reports drift. No revision is stored in the repository.

use crate::repo::{Failure, Run, Step, System};

#[cfg(test)]
mod tests;

/// The libxmlsec1 repository the oracle and the ledgers are built from.
pub(crate) const XMLSEC1: &str = "https://github.com/lsh123/xmlsec.git";
/// The libxslt repository CI checks out.
pub(crate) const LIBXSLT: &str = "https://github.com/GNOME/libxslt.git";
/// The OpenSSL repository its releases and main head come from.
pub(crate) const OPENSSL: &str = "https://github.com/openssl/openssl.git";
const MASTER: &str = "refs/heads/master";

/// Which build of an oracle a run asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Build {
    /// The newest upstream release.
    Release,
    /// The main branch's head.
    Main,
}

impl Build {
    /// The build a command argument or variable names: `release` or `main`.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "release" => Some(Self::Release),
            "main" => Some(Self::Main),
            _ => None,
        }
    }
}

/// Whether `text` is a full Git object id.
pub(crate) fn object_id(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The numeric components of a release version `X.Y.Z` whose parts are
/// joined by `separator`; `None` for anything else, prereleases included.
fn release_version(text: &str, separator: char) -> Option<(u64, u64, u64)> {
    let mut parts = text.split(separator);
    let mut number = || -> Option<u64> {
        let part = parts.next()?;
        (!part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| part.parse().ok())?
    };
    let version = (number()?, number()?, number()?);
    parts.next().is_none().then_some(version)
}

/// How a project names its release tags: a prefix and the separator of the
/// version's numbers (`v1.1.45`, `openssl-4.1.1`, `xmlsec_1_3_13`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tags {
    pub(crate) prefix: &'static str,
    pub(crate) separator: char,
}

const LIBXSLT_TAGS: Tags = Tags {
    prefix: "v",
    separator: '.',
};
const OPENSSL_TAGS: Tags = Tags {
    prefix: "openssl-",
    separator: '.',
};
const XMLSEC1_TAGS: Tags = Tags {
    prefix: "xmlsec_",
    separator: '_',
};

/// The newest release among the tags a `git ls-remote --tags` `listing`
/// shows, as its version (`X.Y.Z`) and the commit it names: tags of the form
/// `tags` describes only, an annotated tag's commit taken from its peeled
/// `^{}` line.
pub(crate) fn newest_release(listing: &str, tags: Tags) -> Option<(String, String)> {
    let mut found: Vec<((u64, u64, u64), String)> = Vec::new();
    for line in listing.lines() {
        let Some((object, reference)) = line.split_once('\t') else {
            continue;
        };
        let Some(tag) = reference.strip_prefix("refs/tags/") else {
            continue;
        };
        let (tag, peeled) = match tag.strip_suffix("^{}") {
            Some(tag) => (tag, true),
            None => (tag, false),
        };
        let Some(version) = tag.strip_prefix(tags.prefix) else {
            continue;
        };
        let Some(number) = release_version(version, tags.separator) else {
            continue;
        };
        if !object_id(object) {
            continue;
        }
        match found.iter_mut().find(|(known, _)| *known == number) {
            // The peeled line names the commit an annotated tag points at.
            Some(entry) if peeled => object.clone_into(&mut entry.1),
            Some(_) => {}
            None => found.push((number, object.to_owned())),
        }
    }
    found
        .into_iter()
        .max_by_key(|(number, _)| *number)
        .map(|((major, minor, patch), commit)| (format!("{major}.{minor}.{patch}"), commit))
}

fn query(run: &mut impl Run, step: &Step) -> Result<String, String> {
    let (status, output) = run.stdout(step)?;
    if status.success() {
        Ok(output)
    } else {
        Err(format!(
            "{} failed: {}",
            step.label,
            crate::repo::describe(status)
        ))
    }
}

/// The head commit of `branch` in `repository` now.
pub(crate) fn head(
    run: &mut impl Run,
    label: &str,
    repository: &str,
    branch: &str,
) -> Result<String, String> {
    let listed = query(
        run,
        &Step::new(label, "git", &["ls-remote", repository, branch]),
    )?;
    // `<commit>\t<ref>`, one line for the one ref asked for.
    match listed.split_whitespace().collect::<Vec<_>>().as_slice() {
        [commit, listed] if *listed == branch && object_id(commit) => Ok((*commit).to_owned()),
        _ => Err(format!("unexpected {label} listing: {listed:?}")),
    }
}

/// The newest release of `repository` among its tags of the form `tags`
/// describes, now.
fn release(
    run: &mut impl Run,
    label: &str,
    repository: &str,
    tags: Tags,
) -> Result<(String, String), String> {
    let listed = query(
        run,
        &Step::new(label, "git", &["ls-remote", "--tags", repository]),
    )?;
    newest_release(&listed, tags).ok_or_else(|| format!("{label}: no release tag listed"))
}

/// The libxmlsec1 oracle: its commit and what it is (`1.3.13` or `master`).
pub(crate) fn xmlsec1(run: &mut impl Run, build: Build) -> Result<(String, String), String> {
    match build {
        Build::Release => {
            let (version, commit) = release(run, "libxmlsec1 releases", XMLSEC1, XMLSEC1_TAGS)?;
            Ok((commit, version))
        }
        Build::Main => Ok((
            head(run, "libxmlsec1 master", XMLSEC1, MASTER)?,
            "master".into(),
        )),
    }
}

/// The libxslt oracle: its commit and what it is (`v1.1.45` or `master`).
pub(crate) fn libxslt(run: &mut impl Run, build: Build) -> Result<(String, String), String> {
    match build {
        Build::Release => {
            let (version, commit) = release(run, "libxslt releases", LIBXSLT, LIBXSLT_TAGS)?;
            Ok((commit, format!("v{version}")))
        }
        Build::Main => Ok((
            head(run, "libxslt master", LIBXSLT, MASTER)?,
            "master".into(),
        )),
    }
}

/// The newest OpenSSL release's version (`4.1.1`).
pub(crate) fn openssl_release(run: &mut impl Run) -> Result<String, String> {
    release(run, "OpenSSL releases", OPENSSL, OPENSSL_TAGS).map(|(version, _)| version)
}

/// OpenSSL master's head commit.
pub(crate) fn openssl_main(run: &mut impl Run) -> Result<String, String> {
    head(run, "OpenSSL master", OPENSSL, MASTER)
}

/// The `name=value` lines naming the oracle revisions of `build`.
pub(crate) fn lines(run: &mut impl Run, build: Build) -> Result<String, String> {
    let (xmlsec1, xmlsec1_label) = xmlsec1(run, build)?;
    let (libxslt, label) = libxslt(run, build)?;
    let openssl = match build {
        Build::Release => openssl_release(run)?,
        Build::Main => openssl_main(run)?,
    };
    Ok(format!(
        "xmlsec1={xmlsec1}\nxmlsec1_label={xmlsec1_label}\nlibxslt={libxslt}\nlibxslt_label={label}\nopenssl={openssl}\n"
    ))
}

pub(crate) fn run(args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let args: Vec<String> = args.collect();
    let build = match args.as_slice() {
        [build] => Build::parse(build),
        _ => None,
    }
    .ok_or("usage: oracle-revisions release|main")?;
    print!("{}", lines(&mut System, build)?);
    Ok(())
}
