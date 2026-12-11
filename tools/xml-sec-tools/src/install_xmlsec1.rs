//! `install-xmlsec1`: builds the libxmlsec1 test oracle into `XMLSEC1_PREFIX`
//! from the revision `XMLSEC1_REVISION` asks for, resolved when the command
//! runs: `release` (the default), the newest upstream release; `master`,
//! upstream master's head; a full commit id, that commit. It prints the
//! commit and version it built. The modern profile builds it against the
//! OpenSSL that `OPENSSL_REVISION` asks for: `release` (the default), the
//! newest upstream release now, verified against the checksum published with
//! it; `main`, upstream master's head now; a release version or a full commit
//! id, that one. No revision is stored in the repository. A cached build is
//! reused only while it is of that build, commit and OpenSSL and passes its
//! version and transform checks again; a new build replaces the previous one
//! only after the same checks pass, and a failure restores it.

use crate::oracle_revisions::{Build, OPENSSL, XMLSEC1, object_id};
use crate::repo::{Failure, Run, Step, System, root};
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// The file in the prefix naming the source commit, version, OpenSSL and
/// build installed.
pub(crate) const MARKER: &str = ".xmlsec-source";
/// The marker's OpenSSL entry of an oracle built against the host's OpenSSL.
const SYSTEM_OPENSSL: &str = "system";
/// Where the oracle's OpenSSL reads its configuration, below the prefix: its
/// `OPENSSLDIR` is the installation, not the build directory removed after it.
const OPENSSL_CONFIGURATION: &str = "ssl/openssl.cnf";
/// Historical algorithms, Triple DES included, are disabled by default
/// upstream; the oracle must expose them to validate the optional
/// compatibility path independently, and a cache built without one is
/// rebuilt. The XSLT interoperability tests need the transform, which
/// xmlsec1 builds only when libxslt development files are present.
pub(crate) const COMPATIBILITY: [&str; 10] = [
    "md5",
    "ripemd160",
    "rsa-md5",
    "rsa-ripemd160",
    "hmac-md5",
    "hmac-ripemd160",
    "ecdsa-ripemd160",
    "tripledes-cbc",
    "kw-tripledes",
    "xslt",
];
/// The modern methods, ML-KEM, ML-DSA and SLH-DSA among them, which upstream
/// builds only on request (`--enable-ml-kem`, `--enable-ml-dsa`,
/// `--enable-slh-dsa`).
pub(crate) const MODERN: [&str; 17] = [
    "eddsa-ed25519",
    "eddsa-ed25519ctx",
    "eddsa-ed25519ph",
    "eddsa-ed448",
    "eddsa-ed448ph",
    "ml-kem-512",
    "ml-kem-768",
    "ml-kem-1024",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-sha2-128f",
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-192f",
    "slh-dsa-sha2-192s",
    "slh-dsa-sha2-256f",
    "slh-dsa-sha2-256s",
];

/// What to install and where.
pub(crate) struct Install {
    pub(crate) prefix: PathBuf,
    /// Build against a private OpenSSL with `EdDSA` and ML-KEM.
    pub(crate) modern: bool,
    /// The OpenSSL the modern profile builds against.
    pub(crate) openssl: Openssl,
    /// A local checkout, at the revision built, exported instead of fetched.
    pub(crate) source: Option<PathBuf>,
    /// The inherited dynamic library path, extended with the oracle's.
    pub(crate) library_path: Option<String>,
    /// The upstream revision to build.
    pub(crate) revision: Revision,
}

/// The upstream revision an installation is built from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Revision {
    /// The newest upstream release: its commit as already resolved, or
    /// resolved when the command runs.
    Release(Option<String>),
    /// Upstream master's head: its commit as already resolved, or resolved
    /// when the command runs.
    Master(Option<String>),
    /// One exact commit, of no named build.
    Commit(String),
}

impl Revision {
    /// The revision `XMLSEC1_REVISION` names (unset or `release`, `master`,
    /// or a full commit id), with the commit `XMLSEC1_COMMIT` gives a release
    /// or master build that was resolved before: CI resolves it once for the
    /// checkout, the cache and the installation, so upstream moving between
    /// the steps cannot split them.
    pub(crate) fn parse(value: Option<&str>, commit: Option<&str>) -> Result<Self, String> {
        let resolved = match commit {
            None => None,
            Some(commit) if object_id(commit) => Some(commit.to_owned()),
            Some(other) => {
                return Err(format!(
                    "XMLSEC1_COMMIT must be a full commit id: {other:?}"
                ));
            }
        };
        match (value, resolved) {
            (None | Some("release"), resolved) => Ok(Self::Release(resolved)),
            (Some("master"), resolved) => Ok(Self::Master(resolved)),
            (Some(commit), None) if object_id(commit) => Ok(Self::Commit(commit.to_owned())),
            (Some(commit), Some(_)) if object_id(commit) => Err(
                "XMLSEC1_COMMIT names the commit of a release or master build; \
                 XMLSEC1_REVISION already names a commit"
                    .to_owned(),
            ),
            (Some(other), _) => Err(format!(
                "XMLSEC1_REVISION must be release, master or a full commit id: {other:?}"
            )),
        }
    }

    /// Which build the marker records: `release`, `master`, or `commit` for a
    /// revision named by its commit alone.
    pub(crate) const fn build(&self) -> &'static str {
        match self {
            Self::Release(_) => "release",
            Self::Master(_) => "master",
            Self::Commit(_) => "commit",
        }
    }
}

/// The OpenSSL a modern oracle is built against, as asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Openssl {
    /// The newest upstream release when the command runs.
    Release,
    /// Upstream master's head when the command runs.
    Main,
    /// One release, by its version.
    Version(String),
    /// One commit.
    Commit(String),
}

impl Openssl {
    /// The OpenSSL `OPENSSL_REVISION` names: unset or `release`, `main`, a
    /// release version `X.Y.Z` or a full commit id.
    pub(crate) fn parse(value: Option<&str>) -> Result<Self, String> {
        match value {
            None | Some("release") => Ok(Self::Release),
            Some("main") => Ok(Self::Main),
            Some(commit) if object_id(commit) => Ok(Self::Commit(commit.to_owned())),
            Some(version) if release(version) => Ok(Self::Version(version.to_owned())),
            Some(other) => Err(format!(
                "OPENSSL_REVISION must be release, main, a release version or a full commit id: {other:?}"
            )),
        }
    }
}

/// Whether `text` is a release version `X.Y.Z`.
fn release(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The OpenSSL a build uses, resolved: one release or one commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OpensslSource {
    Release(String),
    Commit(String),
}

impl OpensslSource {
    /// What the marker records: the version or the commit.
    fn identity(&self) -> &str {
        match self {
            Self::Release(version) => version,
            Self::Commit(commit) => commit,
        }
    }
}

impl Install {
    fn oracle(&self) -> PathBuf {
        self.prefix.join("bin/xmlsec1")
    }

    /// A query of the installed oracle with its own libraries first.
    fn query(&self, flag: &str) -> Step {
        let variable = if std::env::consts::OS == "macos" {
            "DYLD_LIBRARY_PATH"
        } else {
            "LD_LIBRARY_PATH"
        };
        let own = self.prefix.join("lib").display().to_string();
        let path = match self.library_path.as_deref().filter(|path| !path.is_empty()) {
            Some(inherited) => format!("{own}:{inherited}"),
            None => own,
        };
        Step::new(
            format!("xmlsec1 {flag}"),
            &self.oracle().display().to_string(),
            &[flag],
        )
        .with_env(variable, path)
    }
}

/// The source an installation is built from: a commit, the version its
/// `configure.ac` declares, the OpenSSL it is built against (a release
/// version, a commit, or [`SYSTEM_OPENSSL`]) and which build the commit was
/// asked as ([`Revision::build`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Source {
    pub(crate) commit: String,
    pub(crate) version: String,
    pub(crate) openssl: String,
    pub(crate) build: String,
}

impl Source {
    /// The marker's text: the commit, the version, the OpenSSL, then the
    /// build, one per line.
    pub(crate) fn marker(&self) -> String {
        format!(
            "{}\n{}\n{}\n{}\n",
            self.commit, self.version, self.openssl, self.build
        )
    }

    /// The source a marker names; `None` for any other text.
    fn from_marker(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        let (commit, version, openssl, build) =
            (lines.next()?, lines.next()?, lines.next()?, lines.next()?);
        (object_id(commit)
            && !version.is_empty()
            && !openssl.is_empty()
            && ["release", "master", "commit"].contains(&build)
            && lines.next().is_none())
        .then(|| Self {
            commit: commit.to_owned(),
            version: version.to_owned(),
            openssl: openssl.to_owned(),
            build: build.to_owned(),
        })
    }

    fn short(&self) -> &str {
        &self.commit[..12]
    }
}

/// The source the installation under `prefix` records it was built from;
/// `None` without a well-formed marker.
pub(crate) fn installed(prefix: &Path) -> Option<Source> {
    std::fs::read_to_string(prefix.join(MARKER))
        .ok()
        .and_then(|text| Source::from_marker(&text))
}

/// The version `AC_INIT` declares in a `configure.ac`, its second bracketed
/// argument (`AC_INIT([xmlsec1],[1.3.14],[...])`).
pub(crate) fn configured_version(configure: &str) -> Option<String> {
    let arguments = configure
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("AC_INIT("))?;
    let mut quoted = arguments
        .split('[')
        .skip(1)
        .filter_map(|part| part.split_once(']'));
    let (name, _) = quoted.next()?;
    let (version, _) = quoted.next()?;
    (name == "xmlsec1" && !version.is_empty()).then(|| version.to_owned())
}

/// Whether `output`'s first line names xmlsec1 at exactly `version`.
pub(crate) fn version_matches(output: &str, version: &str) -> bool {
    let mut words = output.lines().next().unwrap_or_default().split_whitespace();
    words.next() == Some("xmlsec1") && words.next() == Some(version)
}

fn executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    path.is_file()
}

/// The oracle's version line when it names `expected` and its transforms
/// qualify.
fn validated(
    run: &mut impl Run,
    install: &Install,
    expected: &str,
    openssl: Option<&OpensslSource>,
) -> Result<Option<String>, String> {
    let (status, version) = run.stdout(&install.query("--version"))?;
    let version = version.trim_end_matches('\n').to_owned();
    if !status.success() || !version_matches(&version, expected) {
        return Ok(None);
    }
    Ok(capable(run, install, openssl)?.then_some(version))
}

/// Whether an `openssl version` line names the OpenSSL `source`: a release
/// by its version; a commit's build, whose development version no release
/// names, by being OpenSSL at all (the marker records the commit).
pub(crate) fn openssl_matches(line: &str, source: &OpensslSource) -> bool {
    match source {
        OpensslSource::Release(version) => line.starts_with(&format!("OpenSSL {version} ")),
        OpensslSource::Commit(_) => line.starts_with("OpenSSL "),
    }
}

/// Whether the oracle lists every transform its profile requires, and a
/// modern one carries the OpenSSL `openssl` it was built against.
fn capable(
    run: &mut impl Run,
    install: &Install,
    openssl: Option<&OpensslSource>,
) -> Result<bool, String> {
    let (status, listed) = run.stdout(&install.query("--list-transforms"))?;
    let has = |transform: &&str| listed.contains(&format!("\"{transform}\""));
    if !status.success() || !COMPATIBILITY.iter().all(has) {
        return Ok(false);
    }
    let Some(source) = openssl.filter(|_| install.modern) else {
        return Ok(true);
    };
    let binary = install.prefix.join("bin/openssl");
    // Without its configuration the binary refuses `req` and `ca`.
    if !executable(&binary) || !install.prefix.join(OPENSSL_CONFIGURATION).is_file() {
        return Ok(false);
    }
    let (status, version) = run.stdout(&Step::new(
        "openssl version",
        &binary.display().to_string(),
        &["version"],
    ))?;
    Ok(status.success() && openssl_matches(&version, source) && MODERN.iter().all(has))
}

fn require(run: &mut impl Run, step: &Step) -> Result<(), String> {
    let status = run.status(step)?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "{} failed: {}",
            step.label,
            crate::repo::describe(status)
        ))
    }
}

fn query(run: &mut impl Run, step: &Step) -> Result<Option<String>, String> {
    let (status, output) = run.stdout(step)?;
    Ok(status.success().then(|| output.trim().to_owned()))
}

/// A Git command on `directory`.
fn git(label: &str, directory: &Path, args: &[&str]) -> Step {
    let directory = directory.display().to_string();
    let mut all = vec!["-C", directory.as_str()];
    all.extend(args);
    Step::new(label, "git", &all)
}

/// The commit to build, resolved now. A local checkout must stand on it, so
/// a stale checkout never builds another oracle than the one asked for.
fn resolve(run: &mut impl Run, install: &Install) -> Result<String, String> {
    let commit = match &install.revision {
        Revision::Release(Some(commit))
        | Revision::Master(Some(commit))
        | Revision::Commit(commit) => commit.clone(),
        Revision::Release(None) => crate::oracle_revisions::xmlsec1(run, Build::Release)?.0,
        Revision::Master(None) => crate::oracle_revisions::xmlsec1(run, Build::Main)?.0,
    };
    let Some(local) = &install.source else {
        return Ok(commit);
    };
    let refused = || {
        format!(
            "XMLSEC1_SOURCE_DIR must be an absolute git checkout: {}",
            local.display()
        )
    };
    if !local.is_absolute() || !local.is_dir() {
        return Err(refused());
    }
    let inside = query(
        run,
        &git(
            "source repository",
            local,
            &["rev-parse", "--is-inside-work-tree"],
        ),
    )?;
    if inside.as_deref() != Some("true") {
        return Err(refused());
    }
    let head =
        query(run, &git("source revision", local, &["rev-parse", "HEAD"]))?.unwrap_or_default();
    if head != commit {
        let local = local.display();
        return Err(format!(
            "XMLSEC1_SOURCE_DIR is at {head:?}, the oracle is built from {commit}; \
             run `git -C {local} fetch origin {commit}` and `git -C {local} checkout --detach {commit}`"
        ));
    }
    Ok(commit)
}

/// The OpenSSL a modern build uses, resolved now; `None` for an oracle built
/// against the host's OpenSSL.
fn resolve_openssl(run: &mut impl Run, install: &Install) -> Result<Option<OpensslSource>, String> {
    if !install.modern {
        return Ok(None);
    }
    Ok(Some(match &install.openssl {
        Openssl::Release => OpensslSource::Release(crate::oracle_revisions::openssl_release(run)?),
        Openssl::Main => OpensslSource::Commit(crate::oracle_revisions::openssl_main(run)?),
        Openssl::Version(version) => OpensslSource::Release(version.clone()),
        Openssl::Commit(commit) => OpensslSource::Commit(commit.clone()),
    }))
}

/// What the marker records as the OpenSSL of a build against `openssl`.
fn openssl_identity(openssl: Option<&OpensslSource>) -> String {
    openssl.map_or_else(
        || SYSTEM_OPENSSL.to_owned(),
        |source| source.identity().to_owned(),
    )
}

/// The source of `commit` in `destination`: exported from a local checkout so
/// the build cannot write into it, or fetched at exactly that commit.
fn obtain_source(
    run: &mut impl Run,
    install: &Install,
    commit: &str,
    work: &Path,
    destination: &Path,
) -> Result<(), String> {
    match &install.source {
        Some(local) => export(run, local, commit, work, destination),
        None => fetch(run, commit, destination),
    }
}

/// Exports `commit` of a local checkout; configure writes generated files
/// into its source tree, which must stay reusable by other checks.
fn export(
    run: &mut impl Run,
    local: &Path,
    commit: &str,
    work: &Path,
    destination: &Path,
) -> Result<(), String> {
    let archive = work.join("xmlsec.tar");
    let output = format!("--output={}", archive.display());
    require(
        run,
        &git("source export", local, &["archive", &output, commit]),
    )?;
    std::fs::create_dir_all(destination).map_err(|error| error.to_string())?;
    let file =
        std::fs::File::open(&archive).map_err(|error| format!("{}: {error}", archive.display()))?;
    tar::Archive::new(file)
        .unpack(destination)
        .map_err(|error| format!("unpack source: {error}"))
}

/// The step labels and the name in a mismatch report of one fetched source.
struct Fetched {
    init: &'static str,
    remote: &'static str,
    fetch: &'static str,
    revision: &'static str,
    checkout: &'static str,
    name: &'static str,
}

const XMLSEC1_SOURCE: Fetched = Fetched {
    init: "source init",
    remote: "source remote",
    fetch: "source fetch",
    revision: "fetched revision",
    checkout: "source checkout",
    name: "xmlsec1 source",
};

const OPENSSL_SOURCE: Fetched = Fetched {
    init: "OpenSSL init",
    remote: "OpenSSL remote",
    fetch: "OpenSSL fetch",
    revision: "fetched OpenSSL revision",
    checkout: "OpenSSL checkout",
    name: "OpenSSL source",
};

/// Fetches exactly `commit` from the upstream repository.
fn fetch(run: &mut impl Run, commit: &str, destination: &Path) -> Result<(), String> {
    fetch_commit(run, &XMLSEC1_SOURCE, XMLSEC1, commit, destination)
}

/// Fetches exactly `commit` of `repository` into `destination`; a fetch that
/// brings another commit is refused before anything is built from it.
fn fetch_commit(
    run: &mut impl Run,
    labels: &Fetched,
    repository: &str,
    commit: &str,
    destination: &Path,
) -> Result<(), String> {
    let target = destination.display().to_string();
    require(run, &Step::new(labels.init, "git", &["init", &target]))?;
    require(
        run,
        &git(
            labels.remote,
            destination,
            &["remote", "add", "origin", repository],
        ),
    )?;
    require(
        run,
        &git(
            labels.fetch,
            destination,
            &["fetch", "--depth=1", "origin", commit],
        ),
    )?;
    let fetched = query(
        run,
        &git(labels.revision, destination, &["rev-parse", "FETCH_HEAD"]),
    )?
    .unwrap_or_default();
    if fetched != commit {
        return Err(format!(
            "{} revision mismatch: expected {commit}, got {fetched}",
            labels.name
        ));
    }
    require(
        run,
        &git(
            labels.checkout,
            destination,
            &["checkout", "--detach", commit],
        ),
    )
}

/// The digest a release's published `.sha256` file names for `archive`:
/// `<hex> *<archive>` or `<hex>  <archive>`, one line.
pub(crate) fn published_digest(text: &str, archive: &str) -> Option<String> {
    let mut words = text.split_whitespace();
    let (digest, name) = (words.next()?, words.next()?);
    let named = name.strip_prefix('*').unwrap_or(name) == archive;
    let hex = digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    (named && hex && words.next().is_none()).then(|| digest.to_owned())
}

/// Downloads `url` to `output` under `label`.
fn download(run: &mut impl Run, label: &str, url: &str, output: &Path) -> Result<(), String> {
    let output = output.display().to_string();
    require(
        run,
        &Step::new(
            label,
            "curl",
            &[
                "--fail",
                "--location",
                "--retry",
                "3",
                url,
                "--output",
                &output,
            ],
        ),
    )
}

/// The source of one OpenSSL release, verified against the digest the
/// release publishes beside its archive; returns the source directory.
fn openssl_release_source(
    run: &mut impl Run,
    work: &Path,
    version: &str,
) -> Result<PathBuf, String> {
    use sha2::Digest as _;
    let name = format!("openssl-{version}.tar.gz");
    let url =
        format!("https://github.com/openssl/openssl/releases/download/openssl-{version}/{name}");
    let (archive, published) = (work.join(&name), work.join(format!("{name}.sha256")));
    download(run, "OpenSSL download", &url, &archive)?;
    download(
        run,
        "OpenSSL checksum download",
        &format!("{url}.sha256"),
        &published,
    )?;
    let published = std::fs::read_to_string(&published)
        .map_err(|error| format!("{}: {error}", published.display()))?;
    let expected = published_digest(&published, &name)
        .ok_or_else(|| format!("unreadable published checksum of {name}: {published:?}"))?;
    let data =
        std::fs::read(&archive).map_err(|error| format!("{}: {error}", archive.display()))?;
    if crate::xades::hex(&sha2::Sha256::digest(&data)) != expected {
        return Err(format!("OpenSSL {version} source checksum mismatch"));
    }
    tar::Archive::new(flate2::read::GzDecoder::new(data.as_slice()))
        .unpack(work)
        .map_err(|error| format!("unpack OpenSSL: {error}"))?;
    Ok(work.join(format!("openssl-{version}")))
}

/// A private static OpenSSL with `EdDSA` and ML-KEM, from the release or
/// commit `source`. Its PIC `libcrypto` is embedded in the oracle's backend,
/// so removing the build directory leaves no runtime dependency on it; its
/// `OPENSSLDIR` is `openssldir`, where the installation keeps the
/// configuration. Returns the build prefix and the configuration to install.
fn build_openssl(
    run: &mut impl Run,
    work: &Path,
    jobs: &str,
    openssldir: &Path,
    origin: &OpensslSource,
) -> Result<(PathBuf, PathBuf), String> {
    let source = match origin {
        OpensslSource::Release(version) => openssl_release_source(run, work, version)?,
        OpensslSource::Commit(commit) => {
            let source = work.join("openssl-source");
            fetch_commit(run, &OPENSSL_SOURCE, OPENSSL, commit, &source)?;
            source
        }
    };
    let prefix = work.join("openssl-install");
    let configure = source.join("Configure").display().to_string();
    let install_prefix = format!("--prefix={}", prefix.display());
    let openssldir = format!("--openssldir={}", openssldir.display());
    let configure = Step::new(
        "OpenSSL configure",
        &configure,
        &[
            "no-shared",
            "no-module",
            "no-tests",
            "-fPIC",
            &install_prefix,
            &openssldir,
            "--libdir=lib",
        ],
    )
    .in_directory(&source);
    require(run, &configure)?;
    let directory = source.display().to_string();
    require(
        run,
        &Step::new(
            "OpenSSL build",
            "make",
            &["--directory", &directory, "--jobs", jobs],
        ),
    )?;
    require(
        run,
        &Step::new(
            "OpenSSL install",
            "make",
            &["--directory", &directory, "install_sw"],
        ),
    )?;
    Ok((prefix, source.join("apps/openssl.cnf")))
}

/// Builds and installs the oracle of `commit` against `openssl` below
/// `stage`; returns the staged prefix and the source it was built from.
fn build(
    run: &mut impl Run,
    install: &Install,
    commit: &str,
    openssl: Option<&OpensslSource>,
    work: &Path,
) -> Result<(PathBuf, Source), String> {
    let (source, build, stage) = (work.join("xmlsec"), work.join("build"), work.join("stage"));
    let jobs = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .to_string();
    obtain_source(run, install, commit, work, &source)?;
    let configure = source.join("configure.ac");
    let configure = std::fs::read_to_string(&configure)
        .map_err(|error| format!("{}: {error}", configure.display()))?;
    let version = configured_version(&configure)
        .ok_or("configure.ac declares no xmlsec1 version in AC_INIT")?;
    let origin = Source {
        commit: commit.to_owned(),
        version,
        openssl: openssl_identity(openssl),
        build: install.revision.build().to_owned(),
    };
    let openssl = match openssl.filter(|_| install.modern) {
        Some(source) => {
            let openssldir = install.prefix.join(OPENSSL_CONFIGURATION);
            let openssldir = openssldir.parent().ok_or("configuration directory")?;
            Some(build_openssl(run, work, &jobs, openssldir, source)?)
        }
        None => None,
    };
    for directory in [&build, &stage] {
        std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    }
    let prefix = format!("--prefix={}", install.prefix.display());
    let with_openssl = openssl.as_ref().map_or_else(
        || "--with-openssl".to_owned(),
        |(openssl, _)| format!("--with-openssl={}", openssl.display()),
    );
    // The deprecated algorithms xml-sec still processes are enabled so the
    // oracle can check them; upstream master builds Triple DES only on request.
    let mut options = vec![
        prefix.as_str(),
        "--disable-static",
        "--without-gnutls",
        "--without-nss",
        "--enable-md5",
        "--enable-ripemd160",
        "--enable-des",
    ];
    if install.modern {
        options.extend(["--enable-ml-kem", "--enable-ml-dsa", "--enable-slh-dsa"]);
    }
    options.push(&with_openssl);
    // `autogen.sh` configures the directory it runs in: the build directory,
    // so the source tree stays as exported.
    let autogen = source.join("autogen.sh").display().to_string();
    require(
        run,
        &Step::new("xmlsec1 configure", &autogen, &options).in_directory(&build),
    )?;
    let directory = build.display().to_string();
    require(
        run,
        &Step::new(
            "xmlsec1 build",
            "make",
            &["--directory", &directory, "--jobs", &jobs],
        ),
    )?;
    let destination = format!("DESTDIR={}", stage.display());
    require(
        run,
        &Step::new(
            "xmlsec1 install",
            "make",
            &["--directory", &directory, "install", &destination],
        ),
    )?;
    let relative = install
        .prefix
        .strip_prefix("/")
        .map_err(|_| "the prefix is absolute")?;
    let staged = stage.join(relative);
    if let Some((openssl, configuration)) = openssl {
        // The primitive oracle and the configuration its `req` reads stay with
        // the installation instead of leaving with the build directory.
        let installed = staged.join(OPENSSL_CONFIGURATION);
        if let Some(directory) = installed.parent() {
            std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
        }
        std::fs::copy(&configuration, &installed)
            .map_err(|error| format!("install openssl.cnf: {error}"))?;
        let binary = staged.join("bin/openssl");
        std::fs::copy(openssl.join("bin/openssl"), &binary)
            .map_err(|error| format!("install openssl: {error}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755))
                .map_err(|error| error.to_string())?;
        }
    }
    Ok((staged, origin))
}

/// Why an installation was abandoned, and whether the previous one could not
/// be restored and stays in the work directory.
struct Abandoned {
    message: String,
    backup_kept: bool,
}

impl Abandoned {
    /// The failure; the work directory outlives it when it holds the backup.
    fn report(self, work: tempfile::TempDir) -> String {
        if self.backup_kept {
            drop(work.keep());
        }
        self.message
    }
}

/// The previous installation moved aside while the new one is checked.
struct Promotion {
    prefix: PathBuf,
    backup: Option<PathBuf>,
}

impl Promotion {
    /// Moves `staged` to the prefix, the previous installation into `work`.
    fn new(staged: &Path, prefix: &Path, work: &Path) -> Result<Self, Abandoned> {
        let backup = if prefix.exists() {
            let backup = work.join("previous-install");
            std::fs::rename(prefix, &backup).map_err(|error| Abandoned {
                message: format!("move the previous installation aside: {error}"),
                backup_kept: false,
            })?;
            Some(backup)
        } else {
            None
        };
        let promotion = Self {
            prefix: prefix.to_owned(),
            backup,
        };
        match std::fs::rename(staged, prefix) {
            Ok(()) => Ok(promotion),
            Err(error) => Err(promotion.abandon(format!("promote the new installation: {error}"))),
        }
    }

    /// Removes the new installation and restores the previous one. A backup
    /// that cannot be restored is the failure's result, kept in place.
    fn abandon(self, failure: String) -> Abandoned {
        let removal = if self.prefix.exists() {
            std::fs::remove_dir_all(&self.prefix).err()
        } else {
            None
        };
        if let Some(error) = removal {
            let message = format!("{failure}; removing the new installation failed: {error}");
            return Abandoned {
                message,
                backup_kept: self.backup.is_some(),
            };
        }
        let Some(backup) = self.backup else {
            return Abandoned {
                message: failure,
                backup_kept: false,
            };
        };
        match std::fs::rename(&backup, &self.prefix) {
            Ok(()) => Abandoned {
                message: failure,
                backup_kept: false,
            },
            Err(error) => Abandoned {
                message: format!(
                    "{failure}; failed to restore the previous xmlsec1 installation at {}; backup remains at {}: {error}",
                    self.prefix.display(),
                    backup.display()
                ),
                backup_kept: true,
            },
        }
    }

    /// Keeps the new installation and discards the previous one.
    fn commit(self) -> Result<(), String> {
        self.backup.map_or(Ok(()), |backup| {
            std::fs::remove_dir_all(&backup)
                .map_err(|error| format!("remove the previous installation: {error}"))
        })
    }
}

/// Validates the promoted oracle of `source` and records the source in
/// `marker`; returns its version line.
fn accept(
    run: &mut impl Run,
    install: &Install,
    (source, openssl): (&Source, Option<&OpensslSource>),
    marker: &Path,
) -> Result<String, String> {
    let (status, version) = run.stdout(&install.query("--version"))?;
    let version = version.trim_end_matches('\n').to_owned();
    if !status.success() || !version_matches(&version, &source.version) {
        let shown = if version.is_empty() {
            "<empty output>"
        } else {
            version.as_str()
        };
        return Err(format!(
            "xmlsec1 version mismatch: expected xmlsec1 {}, got {shown}",
            source.version
        ));
    }
    if !capable(run, install, openssl)? {
        return Err(format!(
            "xmlsec1 oracle is missing required compatibility, XSLT, EdDSA, or ML-KEM transforms, or its OpenSSL is not {}",
            source.openssl
        ));
    }
    std::fs::write(marker, source.marker())
        .map_err(|error| format!("record the source commit: {error}"))?;
    Ok(version)
}

pub(crate) fn execute(run: &mut impl Run, install: &Install) -> Result<(), String> {
    let commit = resolve(run, install)?;
    let openssl = resolve_openssl(run, install)?;
    let identity = openssl_identity(openssl.as_ref());
    let asked = install.revision.build();
    let recorded = installed(&install.prefix).filter(|recorded| {
        recorded.commit == commit && recorded.openssl == identity && recorded.build == asked
    });
    if let Some(recorded) = recorded.filter(|_| executable(&install.oracle())) {
        if let Some(version) = validated(run, install, &recorded.version, openssl.as_ref())? {
            println!("{version}");
            println!(
                "xmlsec1 {} ({asked}) of upstream {} with OpenSSL {} is already installed at {}",
                recorded.version,
                recorded.short(),
                recorded.openssl,
                install.prefix.display()
            );
            return Ok(());
        }
        eprintln!(
            "cached xmlsec1 at {} failed version validation; rebuilding",
            install.prefix.display()
        );
    }
    // The build lives beside the prefix, so promotion is a rename on one file system.
    let parent = install.prefix.parent().ok_or("the prefix has a parent")?;
    std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let work = tempfile::Builder::new()
        .prefix(".xmlsec1.")
        .tempdir_in(parent)
        .map_err(|error| error.to_string())?;
    let (staged, source) = build(run, install, &commit, openssl.as_ref(), work.path())?;
    let promotion = match Promotion::new(&staged, &install.prefix, work.path()) {
        Ok(promotion) => promotion,
        Err(abandoned) => return Err(abandoned.report(work)),
    };
    // Any failure here, including a query that cannot start, restores the
    // previous installation; dropping `work` would otherwise delete its backup.
    let marker = install.prefix.join(MARKER);
    let version = match accept(run, install, (&source, openssl.as_ref()), &marker) {
        Ok(version) => version,
        Err(refusal) => return Err(promotion.abandon(refusal).report(work)),
    };
    println!("{version}");
    promotion.commit()?;
    println!(
        "installed xmlsec1 {} ({}) of upstream {} with OpenSSL {} at {}",
        source.version,
        source.build,
        source.commit,
        source.openssl,
        install.prefix.display()
    );
    Ok(())
}

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), Failure> {
    const USAGE: &str = "usage: install-xmlsec1 (configured by XMLSEC1_PREFIX, XMLSEC1_REVISION, XMLSEC1_COMMIT, XMLSEC1_SOURCE_DIR, XMLSEC1_MODERN_ORACLE, OPENSSL_REVISION)";
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let variable = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
    let revision = Revision::parse(
        variable("XMLSEC1_REVISION").as_deref(),
        variable("XMLSEC1_COMMIT").as_deref(),
    )?;
    let openssl = Openssl::parse(variable("OPENSSL_REVISION").as_deref())?;
    let modern = match variable("XMLSEC1_MODERN_ORACLE").as_deref() {
        None | Some("0") => false,
        Some("1") => true,
        Some(_) => return Err("XMLSEC1_MODERN_ORACLE must be 0 or 1".into()),
    };
    let prefix =
        variable("XMLSEC1_PREFIX").map_or_else(|| root().join(".tools/xmlsec1"), PathBuf::from);
    if !prefix.is_absolute() {
        return Err(format!(
            "XMLSEC1_PREFIX must be an absolute path: {}",
            prefix.display()
        )
        .into());
    }
    let library = if std::env::consts::OS == "macos" {
        "DYLD_LIBRARY_PATH"
    } else {
        "LD_LIBRARY_PATH"
    };
    let install = Install {
        prefix,
        modern,
        openssl,
        source: variable("XMLSEC1_SOURCE_DIR").map(PathBuf::from),
        library_path: variable(library),
        revision,
    };
    Ok(execute(&mut System, &install)?)
}
