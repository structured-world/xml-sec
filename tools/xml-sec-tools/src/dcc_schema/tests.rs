use super::{
    CORPUS, ENTRY, LOCK, SCHEMA, SCHEMA_COPY, SOURCES, check, corpus, fetch, files, imports, lock,
    relocate, resolve, update, validate,
};
use crate::repo::{Run, Step, root};
use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitStatus;

/// A publisher serving fixed schemas by URL, following its redirects as
/// `curl --location` does, and recording every command it runs.
struct Publisher {
    schemas: BTreeMap<&'static str, &'static str>,
    redirects: BTreeMap<&'static str, &'static str>,
    commands: Vec<Vec<String>>,
}

impl Publisher {
    /// Serves a curl step; returns its exit status and the URL it retrieved.
    fn serve(&mut self, step: &Step) -> (ExitStatus, String) {
        self.commands.push(step.args.clone());
        if step.program != "curl" {
            return (ExitStatus::from_raw(0), String::new());
        }
        let output = step
            .args
            .iter()
            .skip_while(|arg| *arg != "-o")
            .nth(1)
            .unwrap();
        let requested = step.args.iter().rev().nth(2).unwrap().as_str();
        let url = self.redirects.get(requested).copied().unwrap_or(requested);
        let Some(body) = self.schemas.get(url) else {
            return (ExitStatus::from_raw(22 << 8), String::new());
        };
        std::fs::write(output, body).unwrap();
        (ExitStatus::from_raw(0), url.to_owned())
    }
}

impl Run for Publisher {
    fn status(&mut self, step: &Step) -> Result<ExitStatus, String> {
        Ok(self.serve(step).0)
    }

    fn stdout(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        Ok(self.serve(step))
    }

    fn combined(&mut self, step: &Step) -> Result<(ExitStatus, String), String> {
        Err(format!("unexpected query: {}", step.label))
    }
}

const DCC: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="https://ptb.de/dcc">
  <xs:import namespace="https://ptb.de/si" schemaLocation="https://example.invalid/si/SI.xsd"/>
  <xs:import namespace="http://www.w3.org/2000/09/xmldsig#" schemaLocation='https://example.invalid/d-sig/xmldsig.xsd'/>
</xs:schema>"#;
const SI: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="https://ptb.de/si">
  <xs:import namespace="http://qudt.org/vocab/" schemaLocation="qudt/quantitykind.xsd"/>
</xs:schema>"#;
const QUDT: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"/>"#;
const DSIG: &str = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"/>"#;

fn publisher() -> Publisher {
    Publisher {
        schemas: BTreeMap::from([
            ("https://example.invalid/dcc.xsd", DCC),
            ("https://example.invalid/si/SI.xsd", SI),
            ("https://example.invalid/si/qudt/quantitykind.xsd", QUDT),
            ("https://example.invalid/d-sig/xmldsig.xsd", DSIG),
        ]),
        redirects: BTreeMap::new(),
        commands: Vec::new(),
    }
}

fn locations(xsd: &str) -> Vec<String> {
    imports(xsd)
        .unwrap()
        .into_iter()
        .map(|import| import.location)
        .collect()
}

#[test]
fn imports_lists_import_and_include_locations() {
    // Only schema composition elements name further schemas to read, and
    // each import points at the exact source text of its location value.
    let xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:o="urn:o">
      <xs:import namespace="urn:a" schemaLocation="a.xsd"/>
      <xs:include
          o:schemaLocation="decoy.xsd" schemaLocation = 'b.xsd' />
      <xs:import namespace="urn:c"/>
      <xs:element name="import"/>
    </xs:schema>"#;
    assert_eq!(locations(xsd), ["a.xsd", "b.xsd"]);
    for import in imports(xsd).unwrap() {
        assert_eq!(&xsd[import.value.clone()], import.location);
    }
    assert!(imports("<unclosed").is_err());
}

#[test]
fn relocate_rewrites_every_location_value_whatever_its_layout() {
    // XML 1.0 section 3.1 admits whitespace around `=` and either quote; a
    // schema repeating the same include keeps both elements, each rewritten.
    let xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:include schemaLocation = "t.xsd"/>
      <xs:include schemaLocation='t.xsd'/>
      <xs:import namespace="urn:a" schemaLocation="https://example.invalid/a.xsd"/>
    </xs:schema>"#;
    let relocated = relocate(xsd, &imports(xsd).unwrap(), |location| {
        format!("local-{}", location.len())
    });
    assert_eq!(locations(&relocated), ["local-5", "local-5", "local-29"]);
    assert_eq!(relocated.matches("<xs:include").count(), 2);
}

#[test]
fn locations_resolve_as_uri_references() {
    // XSD 1.0 Part 1 section 4.2.3 reads schemaLocation as a URI reference
    // against the importing schema; RFC 3986 section 5.2 resolves it.
    let base = "https://www.ptb.de/si/v2.2.1/SI_Format.xsd";
    for (location, resolved) in [
        (
            "qudt/quantitykind.xsd",
            "https://www.ptb.de/si/v2.2.1/qudt/quantitykind.xsd",
        ),
        ("./units.xsd", "https://www.ptb.de/si/v2.2.1/units.xsd"),
        ("../v2.2.0/SI.xsd", "https://www.ptb.de/si/v2.2.0/SI.xsd"),
        ("/dcc/dcc.xsd", "https://www.ptb.de/dcc/dcc.xsd"),
        ("//ptb.de/si/SI.xsd", "https://ptb.de/si/SI.xsd"),
        ("https://ptb.de/si/SI.xsd", "https://ptb.de/si/SI.xsd"),
    ] {
        assert_eq!(resolve(base, location), resolved, "{location}");
    }
}

#[test]
fn fetch_reads_every_imported_schema_and_points_at_local_copies() {
    // The validator must never reach the network: each local schema names the
    // local copies of its imports, including relative and transitive ones.
    let directory = tempfile::tempdir().unwrap();
    let mut publisher = publisher();
    let entry = fetch(
        &mut publisher,
        "https://example.invalid/dcc.xsd",
        directory.path(),
    )
    .unwrap();
    assert_eq!(publisher.commands.len(), 4);
    let entry = std::fs::read_to_string(entry).unwrap();
    assert!(!entry.contains("example.invalid"), "{entry}");
    for location in locations(&entry) {
        let imported = std::fs::read_to_string(directory.path().join(location)).unwrap();
        for nested in locations(&imported) {
            assert!(directory.path().join(nested).exists());
        }
    }
}

#[test]
fn relative_imports_resolve_against_the_redirect_target() {
    // RFC 3986 section 5.1.3: the base of a retrieved schema is the URI it was
    // finally retrieved from, so an unversioned address redirecting into a
    // release directory reads the release's relative imports from there.
    let directory = tempfile::tempdir().unwrap();
    let mut publisher = publisher();
    publisher.redirects.insert(
        "https://example.invalid/dcc.xsd",
        "https://example.invalid/v3/dcc.xsd",
    );
    publisher.schemas.insert(
        "https://example.invalid/v3/dcc.xsd",
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:include schemaLocation="types.xsd"/>
</xs:schema>"#,
    );
    publisher
        .schemas
        .insert("https://example.invalid/v3/types.xsd", QUDT);
    fetch(
        &mut publisher,
        "https://example.invalid/dcc.xsd",
        directory.path(),
    )
    .unwrap();
    assert_eq!(publisher.commands.len(), 2);
}

#[test]
fn an_unavailable_schema_fails_the_check() {
    // A schema PTB no longer serves is a failure, not a silent skip.
    let directory = tempfile::tempdir().unwrap();
    let mut publisher = publisher();
    publisher
        .schemas
        .remove("https://example.invalid/si/qudt/quantitykind.xsd");
    assert!(
        fetch(
            &mut publisher,
            "https://example.invalid/dcc.xsd",
            directory.path()
        )
        .is_err()
    );
}

#[test]
fn validation_covers_every_committed_corpus_document_offline() {
    // xmllint runs without network access over the whole corpus.
    let documents = corpus(&root().join(CORPUS)).unwrap();
    assert!(documents.len() >= 2, "{documents:?}");
    let mut publisher = publisher();
    validate(
        &mut publisher,
        std::path::Path::new("schema-0.xsd"),
        &documents,
    )
    .unwrap();
    let [command] = publisher.commands.as_slice() else {
        panic!("one validation command expected");
    };
    assert_eq!(
        command[..4],
        ["--nonet", "--noout", "--schema", "schema-0.xsd"]
    );
    assert_eq!(command.len(), 4 + documents.len());
    assert!(SCHEMA.starts_with("https://www.ptb.de/dcc/"));
}

#[test]
fn update_writes_a_copy_that_check_accepts_until_the_publisher_changes() {
    // `--update` replaces the copy, dropping files the publisher no longer
    // serves; `--check` passes on that copy and names the file a later
    // release changes, so a new schema surfaces without gating validation.
    let copy = tempfile::tempdir().unwrap();
    std::fs::write(copy.path().join("schema-9.xsd"), QUDT).unwrap();
    let schema = "https://example.invalid/dcc.xsd";
    update(&mut publisher(), schema, copy.path()).unwrap();
    assert!(!copy.path().join("schema-9.xsd").exists());
    let sources = std::fs::read_to_string(copy.path().join(SOURCES)).unwrap();
    assert!(
        sources.contains(&format!("{ENTRY} {schema}\n")),
        "{sources}"
    );
    assert_eq!(sources.lines().count(), 4, "{sources}");
    check(&mut publisher(), schema, copy.path()).unwrap();

    let mut released = publisher();
    released.schemas.insert(
        "https://example.invalid/si/qudt/quantitykind.xsd",
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="q"/></xs:schema>"#,
    );
    let drift = check(&mut released, schema, copy.path())
        .unwrap_err()
        .message;
    let changed = sources
        .lines()
        .find(|line| line.ends_with("/qudt/quantitykind.xsd"))
        .and_then(|line| line.split(' ').next())
        .unwrap();
    assert!(drift.contains(changed), "{drift}");
    assert!(!drift.contains(ENTRY), "{drift}");
}

#[test]
fn an_update_failing_midway_never_leaves_a_mix_of_old_and_new_schemas() {
    // A file of the old copy that cannot be overwritten in place must not
    // leave the copy half replaced: offline validation reads it as a whole,
    // so it ends either entirely as published or entirely as it was.
    use std::os::unix::fs::PermissionsExt as _;
    let schema = "https://example.invalid/dcc.xsd";
    let parent = tempfile::tempdir().unwrap();
    let copy = parent.path().join("copy");
    std::fs::create_dir(&copy).unwrap();
    for name in [SOURCES, ENTRY, "schema-2.xsd", "schema-9.xsd"] {
        std::fs::write(copy.join(name), "old").unwrap();
    }
    std::fs::set_permissions(
        copy.join("schema-2.xsd"),
        std::fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    let before = files(&copy).unwrap();
    let published = tempfile::tempdir().unwrap();
    fetch(&mut publisher(), schema, published.path()).unwrap();
    let published = files(published.path()).unwrap();

    let outcome = update(&mut publisher(), schema, &copy);
    let after = files(&copy).unwrap();
    match outcome {
        Ok(()) => assert_eq!(after, published),
        Err(failure) => assert_eq!(after, before, "{}", failure.message),
    }
    let leftovers = || -> Vec<_> {
        std::fs::read_dir(parent.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    };
    assert_eq!(leftovers(), ["copy"]);

    // A publisher failing partway through the imports changes nothing either.
    let mut broken = publisher();
    broken
        .schemas
        .remove("https://example.invalid/si/qudt/quantitykind.xsd");
    let kept = files(&copy).unwrap();
    assert!(update(&mut broken, schema, &copy).is_err());
    assert_eq!(files(&copy).unwrap(), kept);
    assert_eq!(leftovers(), ["copy"]);
}

#[test]
fn the_committed_copy_is_complete_and_never_reaches_the_network() {
    // The required check validates offline: every schema of the committed
    // copy names only local copies of its imports, and the copy is PTB's.
    let copy = root().join(SCHEMA_COPY);
    let sources = std::fs::read_to_string(copy.join(SOURCES)).unwrap();
    assert!(
        sources.contains(&format!("{ENTRY} {SCHEMA}\n")),
        "{sources}"
    );
    for line in sources.lines() {
        let (local, _) = line.split_once(' ').unwrap();
        let xsd = std::fs::read_to_string(copy.join(local)).unwrap();
        for location in locations(&xsd) {
            // The copy is flat, so a local import is a bare file name: no
            // scheme, no root, no `..` and no directory can leave the copy.
            assert!(
                !location.contains([':', '/', '\\']) && location != ".." && location != ".",
                "{local}: {location}"
            );
            assert!(copy.join(&location).is_file(), "{local}: {location}");
        }
    }
}

#[test]
fn a_run_holds_the_checkout_so_another_cannot_interleave() -> Result<(), Box<dyn std::error::Error>>
{
    // A run of one checkout holds an exclusive lock from recovery to its end,
    // so another run's recovery cannot move back the backup a swap in flight
    // still owns; the next run proceeds once the lock is released.
    let directory = tempfile::tempdir()?;
    let held = lock(directory.path())?;
    let other = std::fs::File::open(directory.path().join(LOCK))?;
    assert!(matches!(
        other.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    drop(held);
    other.try_lock()?;
    Ok(())
}
