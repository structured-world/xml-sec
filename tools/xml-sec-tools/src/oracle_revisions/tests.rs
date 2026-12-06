use super::{Build, head, lines, newest_release};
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
        newest_release(&listing, "v"),
        Some(("1.1.10".into(), A.into()))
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
            newest_release(&listing, "v"),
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
        newest_release(&listing, "openssl-"),
        Some(("4.1.1".into(), B.into()))
    );
    assert_eq!(newest_release(&format!("{A}\trefs/tags/v1\n"), "v"), None);
    assert_eq!(newest_release("", "v"), None);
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
fn release_and_main_lines_name_both_oracles() {
    // The release build names libxslt's newest tag and commit and OpenSSL's
    // newest version; the main build names both master heads.
    let mut remote = Remote {
        tags: format!(
            "{A}\trefs/tags/v1.1.45\n{B}\trefs/tags/v1.1.45^{{}}\n{C}\trefs/tags/openssl-4.1.1\n"
        ),
        heads: format!("{D}\trefs/heads/master\n"),
        asked: Vec::new(),
    };
    assert_eq!(
        lines(&mut remote, Build::Release).unwrap(),
        format!("libxslt={B}\nlibxslt_label=v1.1.45\nopenssl=4.1.1\n")
    );
    assert_eq!(
        lines(&mut remote, Build::Main).unwrap(),
        format!("libxslt={D}\nlibxslt_label=master\nopenssl={D}\n")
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

#[test]
fn the_build_is_release_or_main() {
    assert_eq!(Build::parse("release"), Some(Build::Release));
    assert_eq!(Build::parse("main"), Some(Build::Main));
    for value in ["", "master", "latest", "Release"] {
        assert_eq!(Build::parse(value), None, "{value:?}");
    }
}
