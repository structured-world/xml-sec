use super::{DESTINATION, Mode, database, differences, import, manifest, xsltmark_pair};
use crate::repo::root;
use std::path::Path;
use std::process::Command;

fn git(directory: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(directory)
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

#[test]
fn into_refuses_an_empty_destination() {
    // An empty path does not exist, yet staging into it would copy the corpus
    // over same-named files of the working directory.
    let refusal = import(Path::new("."), Mode::Into(std::path::PathBuf::new())).unwrap_err();
    assert_eq!(refusal.code, 2);
    assert!(
        refusal.message.contains("new directory"),
        "{}",
        refusal.message
    );
}

#[test]
fn into_writes_the_import_of_another_checkout_and_never_merges() {
    // The drift job stages libxslt master's tree beside the vendored corpus;
    // the staged tree carries its own manifest and inventory, and an
    // existing directory is refused untouched rather than mixed with it.
    let work = tempfile::tempdir().unwrap();
    let checkout = work.path().join("libxslt");
    for (path, text) in [
        ("tests/REC/case.xsl", "<xsl:stylesheet/>"),
        ("tests/REC/case.xml", "<doc/>"),
        ("tests/REC/case.out", "<out/>"),
        ("tests/XSLTMark/README", "xsltmark"),
        ("tests/docbook/test/README", "docbook"),
        ("Copyright", "MIT"),
    ] {
        let path = checkout.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    git(work.path(), &["init", "-q", "libxslt"]);
    git(&checkout, &["add", "."]);
    git(&checkout, &["commit", "-q", "-m", "tests"]);

    let staged = work.path().join("staged");
    import(&checkout, Mode::Into(staged.clone())).unwrap();
    let cases = std::fs::read_to_string(staged.join("cases.tsv")).unwrap();
    assert!(
        cases.contains("runtest\tREC/case.xsl\tREC/case.xml\tREC/case.out\t\ttransform\n"),
        "{cases}"
    );
    assert_eq!(
        std::fs::read_to_string(staged.join("upstream/tests/REC/case.out")).unwrap(),
        "<out/>"
    );
    let inventory = std::fs::read_to_string(staged.join("files.sha256")).unwrap();
    // Five committed test files and the three generated XSLTMark databases.
    assert_eq!(inventory.lines().count(), 8, "{inventory}");
    assert_eq!(
        std::fs::read_to_string(staged.join("LICENSE")).unwrap(),
        "MIT"
    );

    std::fs::write(staged.join("cases.tsv"), "kept").unwrap();
    let refusal = import(&checkout, Mode::Into(staged.clone())).unwrap_err();
    assert_eq!(refusal.code, 2);
    assert!(
        refusal.message.contains("already exists"),
        "{}",
        refusal.message
    );
    assert_eq!(
        std::fs::read_to_string(staged.join("cases.tsv")).unwrap(),
        "kept"
    );
}

#[test]
fn the_generated_databases_match_upstream_dbgen_output() {
    // The committed databases were written by upstream dbgen.pl; any drift in
    // the port changes the XSLTMark inputs.
    let directory = root().join(DESTINATION).join("upstream/tests/XSLTMark");
    for size in [100, 1000, 10000] {
        let committed = std::fs::read_to_string(directory.join(format!("db{size}.xml"))).unwrap();
        assert_eq!(database(size), committed, "db{size}.xml");
    }
}

#[test]
fn the_manifest_of_the_vendored_tree_is_the_committed_one() {
    // The case list is derived from the donor tree alone, so regenerating it
    // from the vendored copy must reproduce it byte for byte.
    let corpus = root().join(DESTINATION);
    let committed = std::fs::read_to_string(corpus.join("cases.tsv")).unwrap();
    assert_eq!(manifest(&corpus.join("upstream/tests")).unwrap(), committed);
}

#[test]
fn xsltmark_outputs_use_the_makefile_inputs() {
    // Shared databases and renamed stylesheets follow XSLTMark's Makefile.
    assert_eq!(
        xsltmark_pair("dbonerow"),
        ("dbonerow.xsl".into(), "db10000.xml".into())
    );
    assert_eq!(
        xsltmark_pair("depth"),
        ("find.xsl".into(), "depth.xml".into())
    );
    assert_eq!(
        xsltmark_pair("summarize"),
        ("summarize.xsl".into(), "queens.xsl".into())
    );
    assert_eq!(
        xsltmark_pair("bottles"),
        ("bottles.xsl".into(), "bottles.xml".into())
    );
}

#[test]
fn a_check_names_missing_extra_and_changed_files() {
    // Truncation and rewriting of the vendored corpus are both visible.
    let directory = tempfile::tempdir().unwrap();
    let (expected, actual) = (
        directory.path().join("expected"),
        directory.path().join("actual"),
    );
    for tree in [&expected, &actual] {
        std::fs::create_dir_all(tree.join("tests")).unwrap();
        std::fs::write(tree.join("tests/same.xsl"), "same").unwrap();
    }
    assert_eq!(
        differences(&expected, &actual).unwrap(),
        Vec::<String>::new()
    );
    std::fs::write(expected.join("tests/gone.xsl"), "x").unwrap();
    std::fs::write(actual.join("tests/new.xsl"), "x").unwrap();
    std::fs::write(actual.join("tests/same.xsl"), "changed").unwrap();
    let found = differences(&expected, &actual).unwrap();
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(
        found.contains(&"differs: tests/same.xsl".to_owned()),
        "{found:?}"
    );
    assert!(
        found.iter().any(|line| line.ends_with(": tests/gone.xsl")),
        "{found:?}"
    );
    assert!(
        found.iter().any(|line| line.ends_with(": tests/new.xsl")),
        "{found:?}"
    );
}
