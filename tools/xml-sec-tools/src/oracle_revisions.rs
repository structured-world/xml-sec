//! `oracle-revisions release|main`: the upstream revisions the libxslt and
//! OpenSSL oracles are built from, resolved when the command runs, printed
//! as `name=value` lines for a CI step's outputs. Each oracle is built twice:
//! from its newest release, which gates a merge, and from its main head,
//! which reports drift. No revision is stored in the repository.

use crate::repo::{Failure, Run, Step, System};

#[cfg(test)]
mod tests;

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

/// The numeric components of a release version `X.Y.Z`; `None` for anything
/// else, prereleases included.
fn release_version(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.split('.');
    let mut number = || -> Option<u64> {
        let part = parts.next()?;
        (!part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| part.parse().ok())?
    };
    let version = (number()?, number()?, number()?);
    parts.next().is_none().then_some(version)
}

/// The newest release among the tags a `git ls-remote --tags` `listing`
/// shows, as its version and the commit it names: tags `{prefix}X.Y.Z`
/// only, an annotated tag's commit taken from its peeled `^{}` line.
pub(crate) fn newest_release(listing: &str, prefix: &str) -> Option<(String, String)> {
    let mut found: Vec<((u64, u64, u64), String, String)> = Vec::new();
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
        let Some(version) = tag.strip_prefix(prefix) else {
            continue;
        };
        let Some(number) = release_version(version) else {
            continue;
        };
        if !object_id(object) {
            continue;
        }
        match found.iter_mut().find(|(_, name, _)| name == version) {
            // The peeled line names the commit an annotated tag points at.
            Some(entry) if peeled => object.clone_into(&mut entry.2),
            Some(_) => {}
            None => found.push((number, version.to_owned(), object.to_owned())),
        }
    }
    found
        .into_iter()
        .max_by_key(|(number, _, _)| *number)
        .map(|(_, version, commit)| (version, commit))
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

/// The newest release of `repository` among its `{prefix}X.Y.Z` tags now.
fn release(
    run: &mut impl Run,
    label: &str,
    repository: &str,
    prefix: &str,
) -> Result<(String, String), String> {
    let listed = query(
        run,
        &Step::new(label, "git", &["ls-remote", "--tags", repository]),
    )?;
    newest_release(&listed, prefix).ok_or_else(|| format!("{label}: no release tag listed"))
}

/// The libxslt oracle: its commit and what it is (`v1.1.45` or `master`).
pub(crate) fn libxslt(run: &mut impl Run, build: Build) -> Result<(String, String), String> {
    match build {
        Build::Release => {
            let (version, commit) = release(run, "libxslt releases", LIBXSLT, "v")?;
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
    release(run, "OpenSSL releases", OPENSSL, "openssl-").map(|(version, _)| version)
}

/// OpenSSL master's head commit.
pub(crate) fn openssl_main(run: &mut impl Run) -> Result<String, String> {
    head(run, "OpenSSL master", OPENSSL, MASTER)
}

/// The `name=value` lines naming the oracle revisions of `build`.
pub(crate) fn lines(run: &mut impl Run, build: Build) -> Result<String, String> {
    let (libxslt, label) = libxslt(run, build)?;
    let openssl = match build {
        Build::Release => openssl_release(run)?,
        Build::Main => openssl_main(run)?,
    };
    Ok(format!(
        "libxslt={libxslt}\nlibxslt_label={label}\nopenssl={openssl}\n"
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
