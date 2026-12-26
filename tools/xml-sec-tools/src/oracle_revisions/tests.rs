use super::{
    Build, LIBXSLT_TAGS, OPENSSL_TAGS, XMLSEC1_TAGS, head, libdigidocpp_line, lines,
    newest_release, selection,
};
use crate::repo::{Run, Step};
use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitStatus;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccc";
const D: &str = "dddddddddddddddddddddddddddddddddddddddd";

#[test]
fn the_newest_release_is_the_highest_version_not_the_last_listed() {
    // Versions compare by their numbers: 1.1.10 is newer than 1.1.9, and the
    // listing's order says nothing.
    let listing =
        format!("{A}\trefs/tags/v1.1.10\n{B}\trefs/tags/v1.1.9\n{C}\trefs/tags/v1.0.99\n");
    assert_eq!(
        newest_release(&listing, LIBXSLT_TAGS),
        Some(("1.1.10".into(), A.into()))
    );
}

#[test]
fn libxmlsec1_releases_join_their_numbers_with_underscores() {
    // libxmlsec1 tags its releases `xmlsec_1_3_13`; its release candidates
    // (`xmlsec_1_3_13-rc1`, `xmlsec_1_3_1_rc1`) and the old `xmlsec-1_2_9`
    // spelling are not releases of the current series, and the version
    // prints with dots.
    let listing = format!(
        "{A}\trefs/tags/xmlsec_1_3_13\n\
         {B}\trefs/tags/xmlsec_1_3_13^{{}}\n\
         {C}\trefs/tags/xmlsec_1_3_14-rc1\n\
         {C}\trefs/tags/xmlsec_1_3_2_rc1\n\
         {D}\trefs/tags/xmlsec-1_9_9\n\
         {D}\trefs/tags/xmlsec_1_3_9\n"
    );
    assert_eq!(
        newest_release(&listing, XMLSEC1_TAGS),
        Some(("1.3.13".into(), B.into()))
    );
    // A dotted tag is not one of libxmlsec1's.
    assert_eq!(
        newest_release(&format!("{A}\trefs/tags/xmlsec_1.3.14\n"), XMLSEC1_TAGS),
        None
    );
}

#[test]
fn an_annotated_tag_names_the_commit_it_points_at() {
    // `git ls-remote` lists an annotated tag's object and, peeled, its commit;
    // the oracle is built from the commit, in either line order.
    for listing in [
        format!("{A}\trefs/tags/v1.1.45\n{B}\trefs/tags/v1.1.45^{{}}\n"),
        format!("{B}\trefs/tags/v1.1.45^{{}}\n{A}\trefs/tags/v1.1.45\n"),
    ] {
        assert_eq!(
            newest_release(&listing, LIBXSLT_TAGS),
            Some(("1.1.45".into(), B.into())),
            "{listing}"
        );
    }
}

#[test]
fn prereleases_and_other_tags_are_not_releases() {
    // Only `{prefix}X.Y.Z` tags are releases: no alpha, beta, rc, branch-like
    // or differently prefixed tag, and no malformed object id.
    let listing = format!(
        "{A}\trefs/tags/openssl-4.2.0-alpha1\n\
         {B}\trefs/tags/openssl-4.1.1\n\
         {C}\trefs/tags/OpenSSL_1_1_1w\n\
         {D}\trefs/tags/openssl-4.2\n\
         {A}\trefs/tags/openssl-5.0.0.1\n\
         not-an-id\trefs/tags/openssl-9.9.9\n\
         {A}\trefs/heads/openssl-9.9.9\n"
    );
    assert_eq!(
        newest_release(&listing, OPENSSL_TAGS),
        Some(("4.1.1".into(), B.into()))
    );
    assert_eq!(
        newest_release(&format!("{A}\trefs/tags/v1\n"), LIBXSLT_TAGS),
        None
    );
    assert_eq!(newest_release("", LIBXSLT_TAGS), None);
}

/// Answers `git ls-remote` with fixed listings.
struct Remote {
    tags: String,
    heads: String,
    asked: Vec<String>,
}

impl Run for Remote {
    fn status(&mut self, step: &Step) -> Result<ExitStatus, String> {
        Err(format!("unexpected run: {}", step.label))
    }

    fn stdout(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        self.asked
            .push(format!("{} {}", step.label, step.args.join(" ")));
        let answer = if step.args.contains(&"--tags".to_owned()) {
            self.tags.clone()
        } else {
            self.heads.clone()
        };
        Ok((ExitStatus::from_raw(0), answer))
    }

    fn combined(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        Err(format!("unexpected run: {}", step.label))
    }
}

#[test]
fn a_head_listing_must_name_exactly_the_branch_asked() {
    for listing in [
        String::new(),
        "not-a-commit\trefs/heads/master\n".to_owned(),
        format!("{A}\trefs/heads/main\n"),
        format!("{A}\trefs/heads/master\n{B}\trefs/heads/master\n"),
    ] {
        let mut remote = Remote {
            tags: String::new(),
            heads: listing.clone(),
            asked: Vec::new(),
        };
        let error = head(&mut remote, "libxslt master", "repo", "refs/heads/master").unwrap_err();
        assert!(error.contains("libxslt master"), "{listing:?}: {error}");
    }
}

#[test]
fn release_and_main_lines_name_every_oracle() {
    // The release build names libxmlsec1's and libxslt's newest tags with
    // their commits and OpenSSL's newest version; the main build names the
    // master heads.
    let mut remote = Remote {
        tags: format!(
            "{A}\trefs/tags/v1.1.45\n{B}\trefs/tags/v1.1.45^{{}}\n{C}\trefs/tags/openssl-4.1.1\n{A}\trefs/tags/xmlsec_1_3_13\n"
        ),
        heads: format!("{D}\trefs/heads/master\n"),
        asked: Vec::new(),
    };
    assert_eq!(
        lines(&mut remote, Build::Release).unwrap(),
        format!(
            "xmlsec1={A}\nxmlsec1_label=1.3.13\nlibxslt={B}\nlibxslt_label=v1.1.45\nopenssl=4.1.1\n"
        )
    );
    assert_eq!(
        lines(&mut remote, Build::Main).unwrap(),
        format!(
            "xmlsec1={D}\nxmlsec1_label=master\nlibxslt={D}\nlibxslt_label=master\nopenssl={D}\n"
        )
    );
    assert!(
        remote
            .asked
            .iter()
            .any(|asked| asked.contains("lsh123/xmlsec"))
    );
    assert!(
        remote
            .asked
            .iter()
            .any(|asked| asked.contains("GNOME/libxslt"))
    );
    assert!(
        remote
            .asked
            .iter()
            .any(|asked| asked.contains("openssl/openssl"))
    );
    // libdigidocpp is asked for by its own selection alone: its repository
    // failing must not stop a job that does not build it.
    assert!(
        !remote
            .asked
            .iter()
            .any(|asked| asked.contains("libdigidocpp")),
        "{:?}",
        remote.asked
    );
}

#[test]
fn the_libdigidocpp_selection_asks_for_its_repository_alone() {
    for (build, commit) in [(Build::Release, B), (Build::Main, D)] {
        let mut remote = Remote {
            tags: format!("{A}\trefs/tags/v4.5.2\n{B}\trefs/tags/v4.5.2^{{}}\n"),
            heads: format!("{D}\trefs/heads/master\n"),
            asked: Vec::new(),
        };
        assert_eq!(
            libdigidocpp_line(&mut remote, build).unwrap(),
            format!("libdigidocpp={commit}\n")
        );
        assert_eq!(remote.asked.len(), 1, "{:?}", remote.asked);
        assert!(
            remote.asked[0].contains("open-eid/libdigidocpp"),
            "{:?}",
            remote.asked
        );
    }
}

#[test]
fn a_selection_is_a_build_and_optionally_libdigidocpp() {
    let select = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|&arg| arg.to_owned()).collect();
        selection(&args)
    };
    assert_eq!(select(&["release"]), Some((Build::Release, false)));
    assert_eq!(select(&["main", "libdigidocpp"]), Some((Build::Main, true)));
    for args in [
        &[][..],
        &["libdigidocpp"],
        &["release", "openssl"],
        &["release", "libdigidocpp", "main"],
    ] {
        assert_eq!(select(args), None, "{args:?}");
    }
}

#[test]
fn a_listing_without_a_release_is_refused() {
    let mut remote = Remote {
        tags: format!("{A}\trefs/tags/v1.1.45-rc1\n"),
        heads: String::new(),
        asked: Vec::new(),
    };
    let error = lines(&mut remote, Build::Release).unwrap_err();
    assert!(error.contains("no release tag"), "{error}");
}

/// Fails its first `failures` listings, then answers with `listing`.
struct Flaky {
    failures: usize,
    listing: String,
    asked: usize,
}

impl Run for Flaky {
    fn status(&mut self, step: &Step) -> Result<ExitStatus, String> {
        Err(format!("unexpected run: {}", step.label))
    }

    fn stdout(&mut self, _: &Step) -> Result<(ExitStatus, String), String> {
        self.asked += 1;
        if self.asked <= self.failures {
            // git's exit status for an unreachable remote.
            return Ok((ExitStatus::from_raw(128 << 8), String::new()));
        }
        Ok((ExitStatus::from_raw(0), self.listing.clone()))
    }

    fn combined(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        Err(format!("unexpected run: {}", step.label))
    }
}

#[test]
fn a_listing_the_remote_fails_is_asked_again_after_a_pause() {
    // A remote that times out or refuses a connection once is asked again,
    // after a pause, so one dropped connection does not fail the run; one
    // that fails every attempt is reported with the last failure.
    let step = Step::new("OpenSSL releases", "git", &["ls-remote", "--tags", "repo"]);
    let mut flaky = Flaky {
        failures: 2,
        listing: format!("{A}\trefs/tags/openssl-4.1.1\n"),
        asked: 0,
    };
    let mut paused = Vec::new();
    let listed = super::query_retrying(&mut flaky, &step, |pause| paused.push(pause))
        .expect("the third attempt answers");
    assert_eq!(listed, format!("{A}\trefs/tags/openssl-4.1.1\n"));
    assert_eq!(flaky.asked, 3);
    assert_eq!(paused, [super::LISTING_PAUSE; 2]);

    let mut down = Flaky {
        failures: usize::MAX,
        listing: String::new(),
        asked: 0,
    };
    let error = super::query_retrying(&mut down, &step, |_| {}).unwrap_err();
    assert_eq!(down.asked, super::LISTING_ATTEMPTS);
    assert!(error.contains("OpenSSL releases failed"), "{error}");
}

#[test]
fn the_build_is_release_or_main() {
    assert_eq!(Build::parse("release"), Some(Build::Release));
    assert_eq!(Build::parse("main"), Some(Build::Main));
    for value in ["", "master", "latest", "Release"] {
        assert_eq!(Build::parse(value), None, "{value:?}");
    }
}
