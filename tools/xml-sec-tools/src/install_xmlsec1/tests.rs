use super::{
    COMPATIBILITY, Install, MARKER, MODERN, Openssl, OpensslSource, Revision, configured_version,
    execute, openssl_matches, published_digest, version_matches,
};
use crate::repo::{Run, Step};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

const COMMIT: &str = "90b3d51a2b6f0c9e8d7c6b5a4f3e2d1c0b9a8f7e";
const VERSION: &str = "1.3.14";
/// The OpenSSL release the modern tests ask for unless they resolve one.
const OPENSSL_VERSION: &str = "3.5.9";

/// The marker of a release oracle of [`COMMIT`] built against `openssl`.
fn marker(openssl: &str) -> String {
    format!("{COMMIT}\n{VERSION}\n{openssl}\nrelease\n")
}
const CONFIGURE: &str = "dnl Process this file\nAC_PREREQ([2.69])\nAC_INIT([xmlsec1],[1.3.14],[http://www.aleksey.com/xmlsec])\n";

fn listed(transforms: &[&str]) -> String {
    let quoted: Vec<String> = transforms
        .iter()
        .map(|transform| format!("\"{transform}\""))
        .collect();
    quoted.join(",") + "\n"
}

fn executable(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A build toolchain that records each step and answers the oracle's queries.
struct Toolchain {
    prefix: PathBuf,
    /// The answer of the binary already in the prefix, to the first query.
    cached_version: Option<String>,
    version: String,
    transforms: String,
    /// What `git ls-remote` lists for upstream master.
    master: String,
    /// What `git ls-remote --tags` lists for libxmlsec1.
    xmlsec1_tags: String,
    /// What `git ls-remote --tags` lists for OpenSSL.
    openssl_tags: String,
    /// The OpenSSL release archive and its published checksum file, served
    /// by the downloads; `None` refuses the archive download.
    openssl_release: Option<(Vec<u8>, String)>,
    /// What `openssl version` answers.
    openssl_version: String,
    /// The commit a fetch or a local checkout reports.
    revision: String,
    installs: bool,
    /// A query whose process cannot be started.
    unspawnable: Option<&'static str>,
    labels: Vec<String>,
}

impl Toolchain {
    fn new(prefix: &Path) -> Self {
        Self {
            prefix: prefix.to_owned(),
            cached_version: None,
            version: format!("xmlsec1 {VERSION} (openssl)\n"),
            transforms: listed(&COMPATIBILITY),
            master: format!("{COMMIT}\trefs/heads/master\n"),
            xmlsec1_tags: format!(
                "{COMMIT}\trefs/tags/xmlsec_1_3_14\n{}\trefs/tags/xmlsec_1_3_13\n",
                "9".repeat(40)
            ),
            openssl_tags: String::new(),
            openssl_release: None,
            openssl_version: format!("OpenSSL {OPENSSL_VERSION} 30 Sep 2026\n"),
            revision: COMMIT.into(),
            installs: true,
            unspawnable: None,
            labels: Vec::new(),
        }
    }
}

fn exit(code: i32) -> ExitStatus {
    ExitStatus::from_raw(code << 8)
}

impl Run for Toolchain {
    fn status(&mut self, step: &Step) -> Result<ExitStatus, String> {
        self.labels.push(step.label.clone());
        match step.label.as_str() {
            "source init" => {
                std::fs::create_dir_all(&step.args[1]).map_err(|error| error.to_string())?;
            }
            // The fetched tree, as a checkout leaves it.
            "source checkout" => {
                std::fs::write(Path::new(&step.args[1]).join("configure.ac"), CONFIGURE)
                    .map_err(|error| error.to_string())?;
            }
            "source export" => {
                let output = step
                    .args
                    .iter()
                    .find_map(|arg| arg.strip_prefix("--output="))
                    .unwrap();
                let mut archive = tar::Builder::new(std::fs::File::create(output).unwrap());
                for (name, text, mode) in [
                    ("autogen.sh", "#!/bin/sh\n", 0o755),
                    ("configure.ac", CONFIGURE, 0o644),
                ] {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(text.len() as u64);
                    header.set_mode(mode);
                    archive
                        .append_data(&mut header, name, text.as_bytes())
                        .unwrap();
                }
                archive.finish().unwrap();
            }
            "OpenSSL download" | "OpenSSL checksum download" => {
                let Some((archive, checksum)) = &self.openssl_release else {
                    return Ok(exit(42));
                };
                let output = step.args[step.args.len() - 1].clone();
                let data = if step.label == "OpenSSL download" {
                    archive.clone()
                } else {
                    checksum.clone().into_bytes()
                };
                std::fs::write(output, data).map_err(|error| error.to_string())?;
            }
            "xmlsec1 install" if self.installs => {
                let stage = step
                    .args
                    .iter()
                    .find_map(|arg| arg.strip_prefix("DESTDIR="))
                    .unwrap();
                let staged = Path::new(stage).join(self.prefix.strip_prefix("/").unwrap());
                executable(&staged.join("bin/xmlsec1"), "#!/bin/sh\n");
            }
            _ => {}
        }
        Ok(exit(0))
    }

    fn stdout(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        self.labels.push(step.label.clone());
        if self.unspawnable == Some(step.label.as_str()) {
            return Err(format!("{}: cannot start", step.label));
        }
        let answer = match step.label.as_str() {
            "libxmlsec1 master" | "OpenSSL master" => self.master.clone(),
            "libxmlsec1 releases" => self.xmlsec1_tags.clone(),
            "OpenSSL releases" => self.openssl_tags.clone(),
            "source repository" => "true\n".to_owned(),
            "source revision" | "fetched revision" | "fetched OpenSSL revision" => {
                format!("{}\n", self.revision)
            }
            "xmlsec1 --version" => self
                .cached_version
                .take()
                .unwrap_or_else(|| self.version.clone()),
            "xmlsec1 --list-transforms" => self.transforms.clone(),
            "openssl version" => self.openssl_version.clone(),
            other => return Err(format!("unexpected query: {other}")),
        };
        Ok((exit(0), answer))
    }

    fn combined(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        Err(format!("unexpected combined run: {}", step.label))
    }
}

/// A prefix holding a previous installation with a sentinel file.
struct Prefix {
    directory: tempfile::TempDir,
}

impl Prefix {
    fn new(previous: bool) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let prefix = Self { directory };
        if previous {
            std::fs::create_dir_all(prefix.path().join("bin")).unwrap();
            std::fs::write(prefix.path().join("sentinel"), "previous installation").unwrap();
        }
        prefix
    }

    fn path(&self) -> PathBuf {
        self.directory.path().join("xmlsec-prefix")
    }

    /// An installation of the newest release, which the toolchain lists at
    /// [`COMMIT`].
    fn install(&self, modern: bool, source: Option<PathBuf>) -> Install {
        Install {
            prefix: self.path(),
            modern,
            openssl: Openssl::Version(OPENSSL_VERSION.into()),
            source,
            library_path: None,
            revision: Revision::Release(None),
        }
    }

    /// An installation of upstream master's head.
    fn master(&self) -> Install {
        Install {
            revision: Revision::Master(None),
            ..self.install(false, None)
        }
    }

    fn previous_kept(&self) -> bool {
        std::fs::read_to_string(self.path().join("sentinel"))
            .is_ok_and(|text| text == "previous installation")
    }

    fn marker(&self) -> Option<String> {
        std::fs::read_to_string(self.path().join(MARKER)).ok()
    }

    fn debris(&self) -> Vec<String> {
        std::fs::read_dir(self.directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".xmlsec1"))
            .collect()
    }
}

#[test]
fn only_the_built_version_line_qualifies() {
    // Exit status is not identity: the first line must name xmlsec1 at the
    // version the built source declares.
    assert!(version_matches("xmlsec1 1.3.14 (openssl)\nmore", VERSION));
    for output in [
        "",
        "xmlsec1",
        "xmlsec1 1.3.13",
        "other 1.3.14",
        "\nxmlsec1 1.3.14",
    ] {
        assert!(!version_matches(output, VERSION), "{output:?}");
    }
}

#[test]
fn the_version_comes_from_ac_init() {
    // The second bracketed argument of xmlsec1's AC_INIT, nothing else.
    assert_eq!(configured_version(CONFIGURE).as_deref(), Some(VERSION));
    for configure in [
        "",
        "AC_INIT([other],[1.3.14],[x])\n",
        "AC_INIT([xmlsec1],[],[x])\n",
        "AC_INIT([xmlsec1])\n",
        "dnl AC_INIT([xmlsec1],[1.3.14])\n",
    ] {
        assert_eq!(configured_version(configure), None, "{configure:?}");
    }
}

fn asked(toolchain: &Toolchain, label: &str) -> bool {
    toolchain.labels.iter().any(|asked| asked == label)
}

#[test]
fn a_build_of_the_release_records_its_commit_version_and_build() {
    // Without XMLSEC1_REVISION the newest release upstream lists now is
    // built, whatever master is; the marker is written only after
    // validation, and the previous build goes.
    let prefix = Prefix::new(true);
    let mut toolchain = Toolchain::new(&prefix.path());
    toolchain.master = format!("{}\trefs/heads/master\n", "b".repeat(40));
    execute(&mut toolchain, &prefix.install(false, None)).unwrap();
    assert!(!prefix.path().join("sentinel").exists());
    assert_eq!(prefix.marker(), Some(marker("system")));
    assert_eq!(prefix.debris(), Vec::<String>::new());
    assert!(asked(&toolchain, "libxmlsec1 releases"));
    assert!(!asked(&toolchain, "libxmlsec1 master"));
}

#[test]
fn a_build_of_master_builds_its_current_head() {
    // XMLSEC1_REVISION=master builds the head upstream lists now, not the
    // release.
    let prefix = Prefix::new(true);
    let mut toolchain = Toolchain::new(&prefix.path());
    let head = "b".repeat(40);
    toolchain.master = format!("{head}\trefs/heads/master\n");
    toolchain.revision = head.clone();
    execute(&mut toolchain, &prefix.master()).unwrap();
    assert!(asked(&toolchain, "libxmlsec1 master"));
    assert!(!asked(&toolchain, "libxmlsec1 releases"));
    assert_eq!(
        prefix.marker(),
        Some(format!("{head}\n{VERSION}\nsystem\nmaster\n"))
    );
}

#[test]
fn an_explicit_commit_is_built_as_asked() {
    // A commit names no build; the marker says so, and nothing is listed.
    let prefix = Prefix::new(true);
    let mut toolchain = Toolchain::new(&prefix.path());
    let commit = "c".repeat(40);
    toolchain.revision = commit.clone();
    let install = Install {
        revision: Revision::Commit(commit.clone()),
        ..prefix.install(false, None)
    };
    execute(&mut toolchain, &install).unwrap();
    assert!(!asked(&toolchain, "libxmlsec1 master"));
    assert!(!asked(&toolchain, "libxmlsec1 releases"));
    assert_eq!(
        prefix.marker(),
        Some(format!("{commit}\n{VERSION}\nsystem\ncommit\n"))
    );
}

/// A release or master build whose commit was resolved before (CI resolves it
/// once for the checkout, the cache and the installation) is built from that
/// commit under its build's name, without listing upstream again: a release
/// published or a master push between the steps cannot split them.
#[test]
fn a_resolved_commit_is_built_under_its_build_without_listing_again() {
    let prefix = Prefix::new(true);
    let mut toolchain = Toolchain::new(&prefix.path());
    let resolved = "d".repeat(40);
    toolchain.revision = resolved.clone();
    let install = Install {
        revision: Revision::Master(Some(resolved.clone())),
        ..prefix.install(false, None)
    };
    execute(&mut toolchain, &install).unwrap();
    assert!(!asked(&toolchain, "libxmlsec1 master"));
    assert!(!asked(&toolchain, "libxmlsec1 releases"));
    assert_eq!(
        prefix.marker(),
        Some(format!("{resolved}\n{VERSION}\nsystem\nmaster\n"))
    );
}

#[test]
fn the_revision_variable_names_the_release_master_or_one_commit() {
    assert_eq!(Revision::parse(None, None), Ok(Revision::Release(None)));
    assert_eq!(
        Revision::parse(Some("release"), None),
        Ok(Revision::Release(None))
    );
    assert_eq!(
        Revision::parse(Some("master"), None),
        Ok(Revision::Master(None))
    );
    assert_eq!(
        Revision::parse(Some(COMMIT), None),
        Ok(Revision::Commit(COMMIT.into()))
    );
    // XMLSEC1_COMMIT gives a release or master build its resolved commit; it
    // is a full id, and a revision that is itself a commit takes none.
    assert_eq!(
        Revision::parse(Some("release"), Some(COMMIT)),
        Ok(Revision::Release(Some(COMMIT.into())))
    );
    assert_eq!(
        Revision::parse(None, Some(COMMIT)),
        Ok(Revision::Release(Some(COMMIT.into())))
    );
    assert!(
        Revision::parse(Some("master"), Some("c5ef426d"))
            .unwrap_err()
            .contains("XMLSEC1_COMMIT")
    );
    assert!(
        Revision::parse(Some(COMMIT), Some(COMMIT))
            .unwrap_err()
            .contains("XMLSEC1_COMMIT")
    );
    // A branch other than master, a short id, an uppercase id or a version
    // names no build the installer resolves.
    for value in [
        "main",
        "c5ef426d",
        &COMMIT.to_uppercase(),
        "",
        " master",
        "1.3.13",
        "Release",
    ] {
        let error = Revision::parse(Some(value), None).unwrap_err();
        assert!(error.contains("XMLSEC1_REVISION"), "{value:?}: {error}");
    }
}

#[test]
fn a_listing_without_a_release_is_refused_before_building() {
    // Release candidates and the old tag spelling are not releases: nothing
    // to build, and the previous installation stays.
    for tags in [
        String::new(),
        format!("{COMMIT}\trefs/tags/xmlsec_1_3_14-rc1\n"),
        format!("{COMMIT}\trefs/tags/xmlsec-1_2_9\n"),
    ] {
        let prefix = Prefix::new(true);
        let mut toolchain = Toolchain::new(&prefix.path());
        toolchain.xmlsec1_tags = tags.clone();
        let error = execute(&mut toolchain, &prefix.install(false, None)).unwrap_err();
        assert!(error.contains("no release tag"), "{tags:?}: {error}");
        assert!(prefix.previous_kept(), "{tags:?}");
        assert!(!asked(&toolchain, "source init"));
    }
}

#[test]
fn a_cache_of_the_same_commit_as_another_build_is_rebuilt() {
    // The marker names the build an installation is: the master head can be
    // the release commit, and a cache built as master is not reused as the
    // release, so what the installation reports stays true.
    let prefix = cached_as(COMMIT, "system", "master");
    let mut toolchain = Toolchain::new(&prefix.path());
    execute(&mut toolchain, &prefix.install(false, None)).unwrap();
    assert!(built(&toolchain));
    assert_eq!(prefix.marker(), Some(marker("system")));
}

#[test]
fn a_marker_of_an_earlier_format_is_no_cache() {
    // A three-line marker names no build: the installation is rebuilt.
    let prefix = Prefix::new(true);
    executable(&prefix.path().join("bin/xmlsec1"), "#!/bin/sh\n");
    std::fs::write(
        prefix.path().join(MARKER),
        format!("{COMMIT}\n{VERSION}\nsystem\n"),
    )
    .unwrap();
    let mut toolchain = Toolchain::new(&prefix.path());
    execute(&mut toolchain, &prefix.install(false, None)).unwrap();
    assert!(built(&toolchain));
}

#[test]
fn an_unreadable_master_listing_is_refused_before_building() {
    // A listing without exactly master's commit names nothing to build.
    for listing in [
        "",
        "not-a-commit\trefs/heads/master\n",
        &format!("{COMMIT}\trefs/heads/other\n"),
        &format!("{COMMIT}\trefs/heads/master\n{COMMIT}\trefs/heads/master\n"),
    ] {
        let prefix = Prefix::new(true);
        let mut toolchain = Toolchain::new(&prefix.path());
        toolchain.master = listing.to_owned();
        assert!(
            execute(&mut toolchain, &prefix.master()).is_err(),
            "{listing:?}"
        );
        assert!(prefix.previous_kept(), "{listing:?}");
        assert!(!toolchain.labels.iter().any(|label| label == "source init"));
    }
}

#[test]
fn an_unexpected_version_restores_the_previous_installation() {
    // A successful binary with another version never replaces a validated one.
    for output in ["", "xmlsec1\n", "xmlsec1 1.3.13\n", "other 1.3.14\n"] {
        let prefix = Prefix::new(true);
        let mut toolchain = Toolchain::new(&prefix.path());
        toolchain.version = output.into();
        let error = execute(&mut toolchain, &prefix.install(false, None)).unwrap_err();
        assert!(error.contains("version mismatch"), "{output:?}: {error}");
        assert!(prefix.previous_kept(), "{output:?}");
        assert_eq!(prefix.marker(), None);
        assert_eq!(prefix.debris(), Vec::<String>::new());
    }
}

#[test]
fn an_oracle_without_the_xslt_transform_is_refused() {
    // Without libxslt there is no XSLT transform; installation fails instead
    // of the XSLT interoperability tests.
    let prefix = Prefix::new(true);
    let mut toolchain = Toolchain::new(&prefix.path());
    let without_xslt: Vec<&str> = COMPATIBILITY
        .into_iter()
        .filter(|transform| *transform != "xslt")
        .collect();
    toolchain.transforms = listed(&without_xslt);
    let error = execute(&mut toolchain, &prefix.install(false, None)).unwrap_err();
    assert!(error.contains("missing required"), "{error}");
    assert!(prefix.previous_kept());
}

#[test]
fn a_fetched_revision_other_than_the_one_asked_is_refused_before_building() {
    // A fetch that brings another commit than the release's is not the
    // source asked for.
    let prefix = Prefix::new(true);
    let mut toolchain = Toolchain::new(&prefix.path());
    toolchain.revision = "0".repeat(40);
    let error = execute(&mut toolchain, &prefix.install(false, None)).unwrap_err();
    assert!(error.contains("revision mismatch"), "{error}");
    assert!(prefix.previous_kept());
    assert!(
        !toolchain
            .labels
            .iter()
            .any(|label| label == "xmlsec1 build")
    );
}

/// A linked worktree under `prefix`'s directory: Git, not the file system
/// shape, decides what a checkout is.
fn worktree(prefix: &Prefix) -> PathBuf {
    let source = prefix.directory.path().join("linked-worktree");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join(".git"), "gitdir: /elsewhere\n").unwrap();
    source
}

#[test]
fn a_local_checkout_at_the_release_is_exported() {
    let prefix = Prefix::new(true);
    let source = worktree(&prefix);
    let mut toolchain = Toolchain::new(&prefix.path());
    toolchain.master = String::new();
    execute(&mut toolchain, &prefix.install(false, Some(source))).unwrap();
    assert!(!prefix.path().join("sentinel").exists());
    assert_eq!(prefix.marker(), Some(marker("system")));
    assert!(asked(&toolchain, "source export"));
    assert!(!asked(&toolchain, "libxmlsec1 master"));
}

#[test]
fn a_local_checkout_elsewhere_is_refused_with_the_commands_that_move_it() {
    // A stale donor checkout would otherwise build an oracle other than the
    // release without anyone noticing.
    let prefix = Prefix::new(true);
    let source = worktree(&prefix);
    let mut toolchain = Toolchain::new(&prefix.path());
    toolchain.revision = "d".repeat(40);
    let error = execute(&mut toolchain, &prefix.install(false, Some(source))).unwrap_err();
    assert!(error.contains(&"d".repeat(40)), "{error}");
    assert!(
        error.contains(&format!("checkout --detach {COMMIT}")),
        "{error}"
    );
    assert!(prefix.previous_kept());
    assert!(
        !toolchain
            .labels
            .iter()
            .any(|label| label == "source export")
    );
}

#[test]
fn a_failed_first_installation_leaves_no_prefix() {
    // An executable plus marker from a failed run would pass for a validated cache.
    let prefix = Prefix::new(false);
    let mut toolchain = Toolchain::new(&prefix.path());
    toolchain.version = "xmlsec1 1.3.12\n".into();
    assert!(execute(&mut toolchain, &prefix.install(false, None)).is_err());
    assert!(!prefix.path().exists());
}

#[test]
fn a_failed_promotion_restores_the_previous_installation() {
    // The staged rename is the commit point; failing there keeps the old build.
    let prefix = Prefix::new(true);
    let mut toolchain = Toolchain::new(&prefix.path());
    toolchain.installs = false;
    assert!(execute(&mut toolchain, &prefix.install(false, None)).is_err());
    assert!(prefix.previous_kept());
    assert_eq!(prefix.debris(), Vec::<String>::new());
}

#[test]
fn an_oracle_that_cannot_be_queried_restores_the_previous_installation() {
    // Every failure between promotion and commit rolls back; an early return
    // would delete the backup with the work directory and keep the new build.
    for query in ["xmlsec1 --version", "xmlsec1 --list-transforms"] {
        let prefix = Prefix::new(true);
        let mut toolchain = Toolchain::new(&prefix.path());
        toolchain.unspawnable = Some(query);
        let error = execute(&mut toolchain, &prefix.install(false, None)).unwrap_err();
        assert!(error.contains("cannot start"), "{query}: {error}");
        assert!(prefix.previous_kept(), "{query}");
        assert_eq!(prefix.marker(), None);
        assert_eq!(prefix.debris(), Vec::<String>::new());
    }
}

/// A prefix whose previous installation is a cache of `commit` against the
/// host's OpenSSL.
fn cached(commit: &str) -> Prefix {
    cached_with(commit, "system")
}

/// A prefix whose previous installation is a release cache of `commit`
/// against `openssl`.
fn cached_with(commit: &str, openssl: &str) -> Prefix {
    cached_as(commit, openssl, "release")
}

/// A prefix whose previous installation is a cache of `commit` against
/// `openssl`, built as `build`.
fn cached_as(commit: &str, openssl: &str, build: &str) -> Prefix {
    let prefix = Prefix::new(true);
    executable(&prefix.path().join("bin/xmlsec1"), "#!/bin/sh\n");
    std::fs::write(
        prefix.path().join(MARKER),
        format!("{commit}\n{VERSION}\n{openssl}\n{build}\n"),
    )
    .unwrap();
    prefix
}

fn built(toolchain: &Toolchain) -> bool {
    toolchain
        .labels
        .iter()
        .any(|label| label == "xmlsec1 build")
}

#[test]
fn a_cache_of_the_release_commit_is_reused_without_building() {
    // A cache of the commit asked for that passes every check needs no
    // rebuild.
    let prefix = cached(COMMIT);
    let mut toolchain = Toolchain::new(&prefix.path());
    execute(&mut toolchain, &prefix.install(false, None)).unwrap();
    assert!(prefix.previous_kept());
    assert!(!built(&toolchain));
}

#[test]
fn a_cache_without_triple_des_is_not_reused() {
    // Upstream master builds Triple DES only on request; a cache of the same
    // commit built before the request would leave the Triple DES corpus
    // without its transform, so it is rebuilt.
    let prefix = cached(COMMIT);
    let mut toolchain = Toolchain::new(&prefix.path());
    toolchain.transforms = listed(&[
        "md5",
        "ripemd160",
        "rsa-md5",
        "rsa-ripemd160",
        "hmac-md5",
        "hmac-ripemd160",
        "ecdsa-ripemd160",
        "xslt",
    ]);
    let error = execute(&mut toolchain, &prefix.install(false, None)).unwrap_err();
    assert!(built(&toolchain));
    assert!(error.contains("missing required"), "{error}");
    assert!(prefix.previous_kept());
}

#[test]
fn a_cache_of_another_commit_is_rebuilt() {
    // A newer release came out since the cache was built: the oracle follows
    // it.
    let prefix = cached(&"a".repeat(40));
    let mut toolchain = Toolchain::new(&prefix.path());
    execute(&mut toolchain, &prefix.install(false, None)).unwrap();
    assert!(built(&toolchain));
    assert_eq!(prefix.marker(), Some(marker("system")));
}

#[test]
fn a_cached_binary_of_another_version_is_rebuilt() {
    // The marker names the source used then, not the binary there now.
    let prefix = cached(COMMIT);
    let mut toolchain = Toolchain::new(&prefix.path());
    toolchain.cached_version = Some("xmlsec1 1.3.12 (openssl)\n".into());
    execute(&mut toolchain, &prefix.install(false, None)).unwrap();
    assert!(built(&toolchain));
    assert!(!prefix.path().join("sentinel").exists());
}

#[test]
fn a_modern_cache_without_eddsa_is_rebuilt_and_a_failed_rebuild_keeps_it() {
    // A version marker cannot prove that OpenSSL compiled the required
    // algorithms; an older cached backend never satisfies the modern profile.
    let prefix = cached_with(COMMIT, OPENSSL_VERSION);
    let mut toolchain = Toolchain::new(&prefix.path());
    assert!(
        !MODERN
            .iter()
            .any(|transform| toolchain.transforms.contains(transform))
    );
    let error = execute(&mut toolchain, &prefix.install(true, None)).unwrap_err();
    assert!(error.contains("OpenSSL download"), "{error}");
    assert!(prefix.previous_kept());
}

#[test]
fn a_modern_cache_is_reused_only_with_its_openssl_configuration() {
    // The oracle's OpenSSL reads its configuration from the installation, so
    // `openssl req` works once the build directory is gone; a cache without
    // that file cannot issue certificates and is rebuilt.
    for configured in [true, false] {
        let prefix = cached_with(COMMIT, OPENSSL_VERSION);
        executable(&prefix.path().join("bin/openssl"), "#!/bin/sh\n");
        if configured {
            std::fs::create_dir_all(prefix.path().join("ssl")).unwrap();
            std::fs::write(prefix.path().join("ssl/openssl.cnf"), "").unwrap();
        }
        let mut toolchain = Toolchain::new(&prefix.path());
        let mut transforms = COMPATIBILITY.to_vec();
        transforms.extend(MODERN);
        toolchain.transforms = listed(&transforms);
        let result = execute(&mut toolchain, &prefix.install(true, None));
        // A rebuild starts by downloading OpenSSL, which this toolchain refuses.
        let rebuilt = result
            .as_ref()
            .is_err_and(|error| error.contains("OpenSSL download"));
        assert_eq!(rebuilt, !configured, "{result:?}");
        assert_eq!(result.is_ok(), configured, "{result:?}");
        assert!(prefix.previous_kept(), "configured: {configured}");
    }
}

/// A modern prefix holding a usable cache of [`COMMIT`] against `openssl`,
/// and a toolchain whose oracle lists the modern transforms.
fn modern_cache(openssl: &str) -> (Prefix, Toolchain) {
    let prefix = cached_with(COMMIT, openssl);
    executable(&prefix.path().join("bin/openssl"), "#!/bin/sh\n");
    std::fs::create_dir_all(prefix.path().join("ssl")).unwrap();
    std::fs::write(prefix.path().join("ssl/openssl.cnf"), "").unwrap();
    let mut toolchain = Toolchain::new(&prefix.path());
    let mut transforms = COMPATIBILITY.to_vec();
    transforms.extend(MODERN);
    toolchain.transforms = listed(&transforms);
    (prefix, toolchain)
}

#[test]
fn the_default_openssl_is_the_newest_release_listed_now() {
    // Without OPENSSL_REVISION the newest release upstream lists when the
    // command runs is the one asked for: a cache of it is reused, a cache of
    // the previous release is rebuilt.
    let tags = "3333333333333333333333333333333333333333\trefs/tags/openssl-4.1.1\n\
                4444444444444444444444444444444444444444\trefs/tags/openssl-3.5.9\n";
    let (prefix, mut toolchain) = modern_cache("4.1.1");
    toolchain.openssl_tags = tags.into();
    toolchain.openssl_version = "OpenSSL 4.1.1 1 Dec 2026\n".into();
    let release = Install {
        openssl: Openssl::Release,
        ..prefix.install(true, None)
    };
    execute(&mut toolchain, &release).unwrap();
    assert!(!built(&toolchain));
    assert!(
        toolchain
            .labels
            .iter()
            .any(|label| label == "OpenSSL releases")
    );

    let (prefix, mut toolchain) = modern_cache(OPENSSL_VERSION);
    toolchain.openssl_tags = tags.into();
    let release = Install {
        openssl: Openssl::Release,
        ..prefix.install(true, None)
    };
    let error = execute(&mut toolchain, &release).unwrap_err();
    assert!(error.contains("OpenSSL download"), "{error}");
    assert!(prefix.previous_kept());
}

#[test]
fn a_cached_openssl_binary_of_another_release_is_rebuilt() {
    // The marker names the OpenSSL asked for; the binary there must be it.
    let (prefix, mut toolchain) = modern_cache(OPENSSL_VERSION);
    toolchain.openssl_version = "OpenSSL 3.5.8 1 Jul 2026\n".into();
    let error = execute(&mut toolchain, &prefix.install(true, None)).unwrap_err();
    assert!(error.contains("OpenSSL download"), "{error}");
    assert!(prefix.previous_kept());
}

#[test]
fn a_release_archive_must_match_the_checksum_it_publishes() {
    // The archive is checked against the `.sha256` published beside it; a
    // mismatch, or a checksum file naming another archive, stops the build
    // before anything is unpacked or compiled.
    use sha2::Digest as _;
    let archive = b"not really a tarball".to_vec();
    let digest = crate::xades::hex(&sha2::Sha256::digest(&archive));
    for (checksum, expected) in [
        (
            format!("{} *openssl-3.5.9.tar.gz\n", "0".repeat(64)),
            "checksum mismatch",
        ),
        (
            format!("{digest} *openssl-3.5.8.tar.gz\n"),
            "unreadable published checksum",
        ),
    ] {
        let prefix = Prefix::new(true);
        let mut toolchain = Toolchain::new(&prefix.path());
        toolchain.openssl_release = Some((archive.clone(), checksum.clone()));
        let error = execute(&mut toolchain, &prefix.install(true, None)).unwrap_err();
        assert!(error.contains(expected), "{checksum:?}: {error}");
        assert!(prefix.previous_kept());
        assert!(
            !toolchain
                .labels
                .iter()
                .any(|label| label == "OpenSSL configure")
        );
    }
    // A matching checksum passes to unpacking, which this archive fails.
    let prefix = Prefix::new(true);
    let mut toolchain = Toolchain::new(&prefix.path());
    toolchain.openssl_release = Some((archive, format!("{digest} *openssl-3.5.9.tar.gz\n")));
    let error = execute(&mut toolchain, &prefix.install(true, None)).unwrap_err();
    assert!(error.contains("unpack OpenSSL"), "{error}");
}

#[test]
fn openssl_main_builds_the_head_commit_it_fetched() {
    // OPENSSL_REVISION=main builds upstream master's head, fetched at that
    // commit; a fetch that brings another commit is refused before building.
    let head = "e".repeat(40);
    let prefix = Prefix::new(true);
    let mut toolchain = Toolchain::new(&prefix.path());
    toolchain.master = format!("{head}\trefs/heads/master\n");
    toolchain.revision = COMMIT.into();
    let main = Install {
        openssl: Openssl::Main,
        ..prefix.install(true, None)
    };
    let error = execute(&mut toolchain, &main).unwrap_err();
    assert!(
        error.contains("OpenSSL source revision mismatch"),
        "{error}"
    );
    assert!(error.contains(&head), "{error}");
    assert!(
        toolchain
            .labels
            .iter()
            .any(|label| label == "OpenSSL master")
    );
    assert!(
        !toolchain
            .labels
            .iter()
            .any(|label| label == "OpenSSL configure")
    );
    assert!(prefix.previous_kept());
}

#[test]
fn a_cache_of_the_openssl_commit_asked_for_is_reused() {
    // A commit's build has a development version; the marker records the
    // commit, and any OpenSSL binary passes for it.
    let commit = "f".repeat(40);
    let (prefix, mut toolchain) = modern_cache(&commit);
    toolchain.openssl_version = "OpenSSL 4.2.0-dev  (Library: OpenSSL 4.2.0-dev )\n".into();
    let install = Install {
        openssl: Openssl::Commit(commit),
        ..prefix.install(true, None)
    };
    execute(&mut toolchain, &install).unwrap();
    assert!(!built(&toolchain));
}

#[test]
fn the_openssl_variable_names_release_main_a_version_or_a_commit() {
    assert_eq!(Openssl::parse(None), Ok(Openssl::Release));
    assert_eq!(Openssl::parse(Some("release")), Ok(Openssl::Release));
    assert_eq!(Openssl::parse(Some("main")), Ok(Openssl::Main));
    assert_eq!(
        Openssl::parse(Some("4.1.1")),
        Ok(Openssl::Version("4.1.1".into()))
    );
    assert_eq!(
        Openssl::parse(Some(COMMIT)),
        Ok(Openssl::Commit(COMMIT.into()))
    );
    for value in [
        "master",
        "4.1",
        "4.1.1-alpha1",
        "latest",
        "c5ef426d",
        " main",
    ] {
        let error = Openssl::parse(Some(value)).unwrap_err();
        assert!(error.contains("OPENSSL_REVISION"), "{value:?}: {error}");
    }
}

#[test]
fn a_published_checksum_names_its_archive() {
    let digest = "cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62";
    for text in [
        format!("{digest} *openssl-4.1.1.tar.gz\n"),
        format!("{digest}  openssl-4.1.1.tar.gz\n"),
    ] {
        assert_eq!(
            published_digest(&text, "openssl-4.1.1.tar.gz").as_deref(),
            Some(digest),
            "{text:?}"
        );
    }
    for text in [
        String::new(),
        format!("{digest}\n"),
        format!("{digest} *openssl-4.1.0.tar.gz\n"),
        format!("{} *openssl-4.1.1.tar.gz\n", &digest[1..]),
        format!("{} *openssl-4.1.1.tar.gz\n", digest.to_uppercase()),
        format!("{digest} *openssl-4.1.1.tar.gz extra\n"),
    ] {
        assert_eq!(
            published_digest(&text, "openssl-4.1.1.tar.gz"),
            None,
            "{text:?}"
        );
    }
}

#[test]
fn an_openssl_version_line_names_its_release() {
    let release = OpensslSource::Release("4.1.1".into());
    assert!(openssl_matches("OpenSSL 4.1.1 1 Dec 2026", &release));
    for line in [
        "OpenSSL 4.1.10 1 Dec 2026",
        "OpenSSL 4.1.1",
        "LibreSSL 4.1.1 x",
        "",
    ] {
        assert!(!openssl_matches(line, &release), "{line:?}");
    }
    let commit = OpensslSource::Commit(COMMIT.into());
    assert!(openssl_matches("OpenSSL 4.2.0-dev", &commit));
    assert!(!openssl_matches("LibreSSL 4.2.0", &commit));
}
