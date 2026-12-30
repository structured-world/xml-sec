#![expect(
    clippy::expect_used,
    reason = "the ledger and the sources it names are read from the repository; a failure is the test's failure"
)]

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

// Loading `args.rs` through a directory module keeps it a non-`mod.rs` file, so
// its `mod tests;` resolves to `args/tests.rs` exactly as in the CLI crate.
#[path = "../tools/xmlsec1/src"]
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
mod cli_src {
    pub mod args;
}
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
use cli_src::args as cli_args;

const LEDGER_JSON: &str = include_str!("../compatibility/libxmlsec1.json");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    schema_version: u32,
    upstream: Upstream,
    generated_by: String,
    evidence: BTreeMap<String, Evidence>,
    classifications: BTreeMap<String, Classification>,
    divergences: BTreeMap<String, Divergence>,
    items: Vec<Item>,
}

/// The upstream the ledger describes: the version each build declares.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Upstream {
    project: String,
    repository: String,
    release: String,
    master: String,
}

/// A reviewed difference between the release and master builds.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Divergence {
    only_in: String,
    followed: bool,
    rationale: String,
}

#[derive(Debug, Deserialize)]
struct Evidence {
    test: String,
    description: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    kind: String,
    name: String,
    source: String,
    detail: String,
    #[serde(default)]
    conditions: Vec<String>,
    exit_code: Option<i32>,
    /// The one build declaring the item; absent when both declare it alike.
    only_in: Option<String>,
    classification: String,
    /// The reviewed divergence covering an item of one build.
    divergence: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Classification {
    outcome: String,
    rationale: String,
    evidence: String,
}

/// The whole ledger: the items of both builds.
fn full_ledger() -> Ledger {
    serde_json::from_str(LEDGER_JSON).expect("committed capability ledger must be valid JSON")
}

/// The surface the library, the xmlsec1 command and the corpus follow: the
/// items both builds share and those of one build whose divergence is
/// followed.
fn ledger() -> Ledger {
    let mut ledger = full_ledger();
    let divergences = &ledger.divergences;
    ledger.items.retain(|item| {
        item.divergence
            .as_ref()
            .is_none_or(|name| divergences[name].followed)
    });
    ledger
}

fn item_id(item: &Item) -> String {
    format!(
        "{}:{}:{}:{}",
        item.kind,
        item.source,
        item.name,
        item.conditions.join(" ")
    )
}

fn classification<'a>(ledger: &'a Ledger, item: &Item) -> &'a Classification {
    ledger
        .classifications
        .get(&item.classification)
        .unwrap_or_else(|| panic!("{} references unknown classification", item_id(item)))
}

/// The C library's ledger checks, which run against its klass registry and
/// key loader; evidence names them `xml-sec-xmlsec1::ffi::ledger::tests::*`.
const C_LIBRARY_LEDGER_TESTS: &str =
    include_str!("../crates/xml-sec-xmlsec1/src/ffi/ledger/tests.rs");

fn declared_tests() -> BTreeSet<&'static str> {
    declared_tests_in(include_str!("capability_ledger.rs"))
}

fn declared_tests_in(source: &'static str) -> BTreeSet<&'static str> {
    let mut names = BTreeSet::new();
    let mut test_attribute = false;
    for line in source.lines() {
        let line = line.trim();
        if line == "#[test]" {
            test_attribute = true;
        } else if test_attribute {
            if let Some(declaration) = line.strip_prefix("fn ") {
                let name = declaration
                    .split_once('(')
                    .expect("test function declaration must have parameters")
                    .0;
                names.insert(name);
                test_attribute = false;
            } else if !line.starts_with("#[") {
                test_attribute = false;
            }
        }
    }
    names
}

fn validate_evidence(ledger: &Ledger) -> Result<(), String> {
    let referenced_classifications: BTreeSet<_> = ledger
        .items
        .iter()
        .map(|item| item.classification.as_str())
        .collect();
    for key in ledger.classifications.keys() {
        if !referenced_classifications.contains(key.as_str()) {
            return Err(format!(
                "classification {key} is not referenced by any item"
            ));
        }
    }
    let referenced: BTreeSet<_> = ledger
        .classifications
        .values()
        .map(|classification| classification.evidence.as_str())
        .collect();
    let tests = declared_tests();
    let c_library_tests = declared_tests_in(C_LIBRARY_LEDGER_TESTS);
    for (key, evidence) in &ledger.evidence {
        if !referenced.contains(key.as_str()) {
            return Err(format!("evidence {key} is not referenced by any item"));
        }
        let (suite, name) = if let Some(name) = evidence.test.strip_prefix("capability_ledger::") {
            (&tests, name)
        } else if let Some(name) = evidence
            .test
            .strip_prefix("xml-sec-xmlsec1::ffi::ledger::tests::")
        {
            (&c_library_tests, name)
        } else {
            return Err(format!(
                "evidence test {} has no suite prefix",
                evidence.test
            ));
        };
        if !suite.contains(name) {
            return Err(format!("evidence test {name} does not exist in this suite"));
        }
        if evidence.description.is_empty() {
            return Err(format!("evidence {key} has no description"));
        }
    }
    Ok(())
}

#[test]
fn complete_surface_categories_are_stable() {
    // Exact category counts make an upstream or extractor drift visible in review.
    let ledger = ledger();
    assert_eq!(ledger.schema_version, 4);
    assert_eq!(ledger.upstream.project, "libxmlsec1");
    assert_eq!(
        ledger.upstream.repository,
        "https://github.com/lsh123/xmlsec"
    );
    assert!(!ledger.upstream.release.is_empty() && !ledger.upstream.master.is_empty());
    assert_eq!(ledger.generated_by, "xml-sec-capability-ledger/4");
    assert_eq!(ledger.classifications.len(), 37);

    let counts = ledger
        .items
        .iter()
        .fold(BTreeMap::new(), |mut counts, item| {
            *counts.entry(item.kind.as_str()).or_insert(0_usize) += 1;
            counts
        });
    assert_eq!(
        counts,
        BTreeMap::from([
            ("algorithm-uri", 135),
            ("backend-api", 790),
            ("build-define", 50),
            ("callback", 65),
            ("class-id", 1_138),
            ("cli-command", 24),
            ("cli-exit-status", 3),
            ("cli-option", 85),
            ("deprecated-api", 28),
            ("enum", 15),
            ("export-function", 866),
            ("export-variable", 422),
            ("header", 59),
            ("internal-export", 69),
            ("key-format", 11),
            ("macro", 1_715),
            ("registry", 25),
            ("struct-layout", 25),
            ("test-family", 29),
            ("typedef", 81),
            ("wire-string", 287),
        ])
    );
}

#[test]
fn every_item_of_one_build_names_a_reviewed_divergence() {
    // An item the release and master declare differently names its build and
    // the divergence that says whether the library offers that build's form;
    // an item both declare alike names neither. Every divergence is used.
    let ledger = full_ledger();
    let mut used = BTreeSet::new();
    for item in &ledger.items {
        let id = item_id(item);
        match (&item.only_in, &item.divergence) {
            (None, None) => {}
            (Some(build), Some(name)) => {
                let divergence = ledger
                    .divergences
                    .get(name)
                    .unwrap_or_else(|| panic!("{id} names unknown divergence {name}"));
                assert_eq!(&divergence.only_in, build, "{id}");
                assert!(!divergence.rationale.is_empty(), "{name} has no rationale");
                used.insert(name.as_str());
            }
            other => panic!("{id} has an inconsistent build mark {other:?}"),
        }
    }
    assert_eq!(
        used,
        ledger.divergences.keys().map(String::as_str).collect(),
        "every divergence is used"
    );
}

#[test]
fn a_followed_declaration_of_one_build_is_declared_by_the_library_headers() {
    // The divergences' claims are checked against the headers the library
    // ships: a function or variable of either build the library follows is
    // declared there as that build declares it (but for formatting, parameter
    // names and master's deprecation marker), so a program written for either
    // build compiles. One the library does not offer is declared in no form.
    let ledger = full_ledger();
    let headers: String = compatible_headers()
        .into_iter()
        .map(|(_, text)| text)
        .collect();
    let declared = exported_words(&headers);
    let declarations = header_declarations(&headers);
    // Empty when the release and master declare the same functions and
    // variables.
    for item in ledger.items.iter().filter(|item| {
        item.only_in.is_some()
            && ["export-function", "export-variable"].contains(&item.kind.as_str())
            && !from_backend_header(item)
    }) {
        let name = item.name.as_str();
        let label = format!(
            "{} ({})",
            item_id(item),
            item.divergence.as_deref().unwrap_or_default()
        );
        let divergence = &ledger.divergences[item.divergence.as_deref().expect("a divergence")];
        if !divergence.followed || item.classification == "not-offered-c-surface" {
            assert!(!declared.contains(name), "{label} is declared");
            continue;
        }
        assert!(declared.contains(name), "{label} is not declared");
        // A plain variable has neither a parameter list nor an array bound.
        if !item.detail.contains(['(', '[']) {
            continue;
        }
        let shipped = declarations
            .iter()
            .find(|declaration| {
                declaration.contains(&format!("{name}("))
                    || declaration.contains(&format!("{name}["))
            })
            .unwrap_or_else(|| panic!("{label} has no declaration"));
        assert_eq!(*shipped, normalized_declaration(&item.detail), "{label}");
    }
}

/// Every exported declaration of `headers`, from the export marker up to its
/// semicolon, normalized for comparing what it declares.
fn header_declarations(headers: &str) -> Vec<String> {
    headers
        .split(';')
        .map(|statement| {
            // A statement leaves out preprocessor lines, with their
            // backslash continuations, and line comments.
            let mut directive = false;
            statement
                .lines()
                .filter(|line| {
                    let trimmed = line.trim_start();
                    let skipped = directive || trimmed.starts_with('#');
                    directive = skipped && line.trim_end().ends_with('\\');
                    !skipped && !trimmed.starts_with("//")
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter_map(|statement| {
            let start = statement.rfind("XMLSEC_EXPORT")?;
            Some(normalized_declaration(&statement[start..]))
        })
        .collect()
}

/// A declaration with its formatting, its parameter names (which change no
/// prototype) and master's deprecation marker removed, for comparing what it
/// declares. The `printf` attribute of `xmlSecError` has one spelling, the
/// release's, whose macro names the same two parameters as master's. A name in parentheses, which keeps a macro of the same name from
/// expanding, is the plain name.
fn normalized_declaration(text: &str) -> String {
    let mut compact = compact_declaration(&text.replace(
        "XMLSEC_PRINTF_ATTRIBUTE(7, 8)",
        "XMLSEC_ERRORS_PRINTF_ATTRIBUTE",
    ));
    if let Some((head, rest)) = compact.split_once('(')
        && let Some((name, tail)) = rest.split_once(")(")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        // As a compact declaration has it: no space after a pointer's `*`.
        let head = head.trim_end();
        let space = if head.ends_with('*') { "" } else { " " };
        compact = format!("{head}{space}{name}({tail}");
    }
    let (Some(open), Some(close)) = (compact.find('('), compact.rfind(')')) else {
        return compact;
    };
    if open > close {
        return compact;
    }
    let parameters: Vec<String> = compact[open + 1..close]
        .split(',')
        .map(|parameter| pointer_type(parameter_type(parameter)))
        .collect();
    format!(
        "{}({}){}",
        &compact[..open],
        parameters.join(","),
        &compact[close + 1..]
    )
}

/// `kind` with a pointer to a libxmlsec1 structure under its `Ptr` name, the
/// typedef of the same type: `xmlSecBuffer*` is `xmlSecBufferPtr`.
fn pointer_type(kind: &str) -> String {
    match kind.strip_suffix('*') {
        Some(name)
            if name.starts_with("xmlSec") && name.chars().all(|c| c.is_ascii_alphanumeric()) =>
        {
            format!("{name}Ptr")
        }
        _ => kind.to_owned(),
    }
}

/// The type of a compacted `parameter`, its name left out. The trailing
/// identifier is a name only when a type stands before it: not when it is a
/// C type keyword itself (`unsigned int`), and not when only qualifiers
/// precede it (`const xmlSecByte`), so unnamed types keep every word.
fn parameter_type(parameter: &str) -> &str {
    const TYPE_WORDS: [&str; 10] = [
        "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool",
    ];
    const QUALIFIERS: [&str; 8] = [
        "const", "volatile", "struct", "enum", "union", "signed", "unsigned", "register",
    ];
    let start = parameter
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |index| index + 1);
    let (kind, identifier) = parameter.split_at(start);
    let only_qualifiers = !kind.contains('*')
        && kind
            .split_whitespace()
            .all(|word| QUALIFIERS.contains(&word));
    if TYPE_WORDS.contains(&identifier) || only_qualifiers {
        parameter
    } else {
        kind.trim_end()
    }
}

/// Parameter names are left out, the types of unnamed parameters kept whole.
#[test]
fn parameter_names_are_left_out_and_unnamed_types_kept() {
    // Different names of one type compare equal.
    assert_eq!(
        normalized_declaration("int f (FILE * fd, const xmlChar * str);"),
        normalized_declaration("int f (FILE * file, const xmlChar * text);")
    );
    // Unnamed types differing in one word do not.
    assert_ne!(
        normalized_declaration("int f (unsigned int);"),
        normalized_declaration("int f (unsigned long);")
    );
    assert_ne!(
        normalized_declaration("int f (const xmlSecByte);"),
        normalized_declaration("int f (const xmlChar);")
    );
    assert_eq!(
        normalized_declaration("int f (unsigned long count);"),
        normalized_declaration("int f (unsigned long);")
    );
    // A structure pointer is its typedef; one to a constant is not.
    assert_eq!(
        normalized_declaration("int (xmlSecF) (xmlSecBuffer* buffer);"),
        normalized_declaration("int xmlSecF(xmlSecBufferPtr);")
    );
    assert_ne!(
        normalized_declaration("int f (const xmlSecBuffer* buffer);"),
        normalized_declaration("int f (xmlSecBufferPtr);")
    );
}

/// A declaration with its formatting and master's deprecation marker
/// removed.
fn compact_declaration(text: &str) -> String {
    let text = text
        .trim()
        .trim_end_matches(';')
        .replace("XMLSEC_DEPRECATED", " ");
    let mut compact = String::new();
    for word in text.split_whitespace() {
        let joins =
            compact.ends_with(['(', '*', ',']) || word.starts_with(['(', ')', ',', '*', '[']);
        if !compact.is_empty() && !joins {
            compact.push(' ');
        }
        compact.push_str(word);
    }
    compact
}

#[test]
fn every_entry_is_unique_sorted_and_evidenced() {
    // Deterministic ordering and complete evidence keep regeneration reviewable.
    // Identity is the declaration and its branch, never a donor line number.
    let ledger = full_ledger();
    let sort_keys: Vec<_> = ledger
        .items
        .iter()
        .map(|item| {
            (
                &item.kind,
                &item.name,
                &item.source,
                &item.detail,
                &item.conditions,
            )
        })
        .collect();
    assert_eq!(
        sort_keys.iter().collect::<BTreeSet<_>>().len(),
        sort_keys.len()
    );
    let mut sorted = sort_keys.clone();
    sorted.sort();
    assert_eq!(sort_keys, sorted);

    for item in &ledger.items {
        let id = item_id(item);
        let classification = classification(&ledger, item);
        assert!(!item.name.is_empty(), "{id} has no name");
        assert!(!item.source.is_empty(), "{id} has no source");
        // A wire string's detail is its value, which may be empty
        // (`xmlSecStringEmpty`).
        assert!(
            !item.detail.is_empty() || item.kind == "wire-string",
            "{id} has no extracted detail"
        );
        assert_eq!(
            item.exit_code.is_some(),
            item.kind == "cli-exit-status",
            "{id} has inconsistent exit-status metadata"
        );
        assert!(
            !classification.rationale.is_empty(),
            "{id} has no rationale"
        );
        assert!(
            ledger.evidence.contains_key(&classification.evidence),
            "{id} references unknown evidence {}",
            classification.evidence
        );
        assert_ne!(item.classification, "");
        assert!(
            item.conditions
                .iter()
                .all(|condition| condition.starts_with('#'))
        );
        assert!(
            [
                "exact",
                "source-compatible",
                "behavior-compatible",
                "compatibility-profile-only",
                "provider-limited",
                "intentionally-unsupported",
                "binary-abi-incompatible",
                "planned",
            ]
            .contains(&classification.outcome.as_str()),
            "{id} has undocumented outcome {}",
            classification.outcome
        );
    }
    validate_evidence(&ledger).expect("all evidence must be referenced and executable");
}

#[test]
fn orphaned_or_stale_evidence_is_rejected() {
    // Evidence must remain both reachable from an item and executable by this suite.
    let mut orphaned = full_ledger();
    orphaned.evidence.insert(
        "orphaned".into(),
        Evidence {
            test: "capability_ledger::complete_surface_categories_are_stable".into(),
            description: "unused evidence".into(),
        },
    );
    assert!(
        validate_evidence(&orphaned)
            .expect_err("orphaned evidence must fail")
            .contains("not referenced")
    );

    let mut stale = full_ledger();
    stale
        .evidence
        .values_mut()
        .next()
        .expect("ledger must contain evidence")
        .test = "capability_ledger::renamed_or_deleted_test".into();
    assert!(
        validate_evidence(&stale)
            .expect_err("stale test reference must fail")
            .contains("does not exist")
    );
}

/// Where libxmlsec1 keeps the headers of its crypto backends.
const BACKEND_HEADERS: [&str; 6] = ["gcrypt", "gnutls", "mscng", "mscrypto", "nss", "openssl"];

fn from_backend_header(item: &Item) -> bool {
    BACKEND_HEADERS.iter().any(|backend| {
        item.source
            .starts_with(&format!("include/xmlsec/{backend}/"))
    })
}

/// The libxmlsec1-compatible headers, as `(file name, text)`.
fn compatible_headers() -> Vec<(String, String)> {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/xml-sec-xmlsec1/include/xmlsec");
    let mut headers: Vec<_> = std::fs::read_dir(&directory)
        .expect("the libxmlsec1-compatible include directory")
        .map(|entry| entry.expect("an include directory entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "h"))
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("a readable header");
            let name = path
                .file_name()
                .expect("a header file name")
                .to_string_lossy()
                .into_owned();
            (name, text)
        })
        .collect();
    headers.sort();
    headers
}

/// Every identifier of the exported declarations of `text`, each read from
/// the line starting with the export marker through its terminating `;`, so
/// a name on a later line of the declaration is included.
fn exported_words(text: &str) -> BTreeSet<&str> {
    let mut words = BTreeSet::new();
    let mut inside = false;
    for line in text.lines() {
        inside = inside || line.starts_with("XMLSEC_EXPORT");
        if !inside {
            continue;
        }
        words.extend(
            line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .filter(|word| !word.is_empty()),
        );
        inside = !line.contains(';');
    }
    words
}

/// Whether `text` declares the exported function `name`.
fn declares(text: &str, name: &str) -> bool {
    exported_words(text).contains(name)
}

#[test]
fn a_declaration_split_across_lines_is_seen() {
    // The exclusion checks must not miss a declaration whose name follows the
    // export marker on a later line.
    let header = "XMLSEC_EXPORT int\n    xmlSecBufferReadFile(xmlSecBufferPtr buf,\n        const char* filename);\nint xmlSecOther(void);\n";
    assert!(declares(header, "xmlSecBufferReadFile"));
    assert!(declares(header, "xmlSecBufferPtr"));
    assert!(!declares(header, "xmlSecOther"));
}

/// What the library's ABI snapshot of one tuple records: its exports and,
/// for every klass getter, whether it resolves to a klass.
struct LibrarySnapshot {
    exports: BTreeSet<String>,
    klasses: BTreeMap<String, bool>,
}

#[derive(Deserialize)]
struct SnapshotFile {
    exports: Vec<SnapshotExport>,
    probes: Vec<String>,
}

#[derive(Deserialize)]
struct SnapshotExport {
    name: String,
}

/// The snapshots CI checks against the built library on Linux `x86_64` and
/// on Windows (MSVC), parsed from `text`.
fn library_snapshot(text: &str) -> LibrarySnapshot {
    let file: SnapshotFile = serde_json::from_str(text).expect("the library's ABI snapshot");
    let klasses = file
        .probes
        .iter()
        .filter_map(|probe| {
            let (getter, result) = probe.split_once(' ')?;
            getter
                .ends_with("GetKlass")
                .then(|| (getter.to_owned(), result != "null"))
        })
        .collect();
    LibrarySnapshot {
        exports: file.exports.into_iter().map(|export| export.name).collect(),
        klasses,
    }
}

/// The klass getter a class identity macro expands to.
fn klass_getter(detail: &str) -> Option<&str> {
    detail
        .strip_suffix("()")?
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .filter(|getter| getter.ends_with("GetKlass"))
}

#[test]
fn c_library_classifications_follow_its_exports() {
    // The generic C surface is classified from what the library does: a
    // declared function or variable it exports, and a klass identity that
    // resolves to a klass, is implemented (without a C tier, so no item
    // claims source or binary compatibility); one it does not export, or
    // whose getter returns null, is planned or intentionally unsupported.
    // Both builds' declarations are checked: a form of one build the library
    // does not follow is not offered and must say so.
    let ledger = full_ledger();
    let linux = library_snapshot(include_str!(
        "../compatibility/xml-sec-xmlsec1-abi-linux-x86_64-gnu.json"
    ));
    // The declarations a Windows build alone has are judged by its exports.
    let windows = library_snapshot(include_str!(
        "../compatibility/xml-sec-xmlsec1-abi-windows-x86_64-msvc.json"
    ));
    let (mut implemented, mut missing) = (0, 0);
    for item in ledger
        .items
        .iter()
        .filter(|item| !from_backend_header(item) && item.kind != "internal-export")
    {
        let id = item_id(item);
        let snapshot = if item
            .conditions
            .iter()
            .any(|condition| condition == "#if defined(XMLSEC_WINDOWS)")
        {
            &windows
        } else {
            &linux
        };
        let outcome = classification(&ledger, item).outcome.as_str();
        // The form of one build the library does not follow is offered by
        // nothing, whatever its kind: the headers carry the other build's form.
        let unfollowed = item
            .divergence
            .as_ref()
            .is_some_and(|name| !ledger.divergences[name].followed);
        let offered = match item.kind.as_str() {
            "export-function" | "export-variable" | "registry" | "deprecated-api" => {
                Some(!unfollowed && snapshot.exports.contains(&item.name))
            }
            "class-id" => klass_getter(&item.detail).map(|getter| {
                !unfollowed
                    && snapshot.exports.contains(getter)
                    && snapshot.klasses.get(getter).copied().unwrap_or(true)
            }),
            "header" | "macro" | "build-define" | "enum" | "struct-layout" | "callback"
            | "typedef" | "wire-string" => Some(!unfollowed),
            _ => None,
        };
        let Some(offered) = offered else { continue };
        if offered {
            implemented += 1;
            assert_eq!(outcome, "binary-abi-incompatible", "{id}");
        } else {
            missing += 1;
            assert!(
                matches!(outcome, "planned" | "intentionally-unsupported"),
                "{id} is not offered but classified {outcome}"
            );
        }
    }
    assert!(implemented > 0);
    // The functions that read or write files or need a libxml2 parser context
    // (11 declarations), the GOST klasses (9), the version macros of the
    // release (4) and master's numbering of the allocation modes (1).
    assert_eq!(missing, 25);
}

#[test]
fn both_builds_record_the_returned_type_of_an_export_alike() {
    // A function both builds declare with the same result is a pointer in
    // both or in neither, also where one declares the pointer type in a
    // private header only (xmlSecPtrListId in master).
    let ledger = full_ledger();
    let result_types = |name: &str| -> BTreeSet<&str> {
        ledger
            .items
            .iter()
            .filter(|item| {
                item.name == name
                    && matches!(item.kind.as_str(), "export-function" | "internal-export")
            })
            .filter_map(|item| item.detail.split(name).next())
            .map(str::trim)
            .collect()
    };
    let baseline: serde_json::Value = serde_json::from_str(include_str!(
        "../compatibility/libxmlsec1-abi-linux-x86_64.json"
    ))
    .expect("the binary baseline is JSON");
    let mut returned: BTreeMap<&str, BTreeSet<bool>> = BTreeMap::new();
    for function in baseline["functions"].as_array().expect("the functions") {
        let name = function["name"].as_str().expect("a name");
        returned
            .entry(name)
            .or_default()
            .insert(function["returns"]["kind"] == "value");
    }
    let differing: Vec<&str> = returned
        .iter()
        .filter(|(name, kinds)| kinds.len() > 1 && result_types(name).len() == 1)
        .map(|(name, _)| *name)
        .collect();
    assert!(differing.is_empty(), "{differing:?}");
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
#[test]
fn native_algorithm_claims_match_the_rust_api() {
    // The URI classifications follow what the core accepts: every URI the
    // ledger classifies as offered passes through a production parser or
    // reader of the core, and every planned or unsupported one is refused by
    // all of them. Both builds' URIs are checked, since a release identifier
    // master replaced must stay refused.
    let ledger = full_ledger();
    let mut offered = 0;
    for item in ledger
        .items
        .iter()
        .filter(|item| item.kind == "algorithm-uri")
    {
        let id = item_id(item);
        let accepted = core_accepts(item);
        let positive = matches!(
            classification(&ledger, item).outcome.as_str(),
            "behavior-compatible" | "compatibility-profile-only"
        );
        match item.classification.as_str() {
            // The build feature, not the API, decides whether the parsers
            // know the URI.
            "feature-gated-legacy-uri" => {
                assert_eq!(accepted, cfg!(feature = "legacy-algorithms"), "{id}");
            }
            // Its parameter is a stylesheet; xslt_transform_contract_executes
            // runs it with and without the feature.
            "feature-gated-xslt-uri" => {}
            // An element of this type yields no key in either library: the
            // claim is that the core reads it as libxmlsec1 does, as nothing.
            "unread-key-info-uri" => assert!(!accepted, "{id}"),
            // The XDH key-data klass has no element: the C library's
            // registered klass carries the identifier (c-klass-registry).
            "native-key-store-uri" if item.name == "xmlSecHrefXDHKeyValue" => {
                assert!(!accepted, "{id}");
            }
            _ => assert_eq!(accepted, positive, "{id}"),
        }
        offered += usize::from(positive && item.only_in.as_deref() != Some("release"));
    }
    assert_eq!(offered, 126);
}

/// Whether a parser or reader of the core accepts the URI `item` records:
/// an algorithm identifier, a transform, a `KeyInfo` element or `RetrievalMethod`
/// type, or a key value of an xmlsec key store. Any parser counts: the item
/// classifies the URI, and the constant's name is the donor's pairing, which
/// `xmlsec1-headers --check` holds to the donor's bytes.
#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
fn core_accepts(item: &Item) -> bool {
    use xml_sec::c14n::C14nAlgorithm;
    use xml_sec::policy::{KeyAgreementAlgorithm, KeyDerivationAlgorithm};
    use xml_sec::provider::KeyEncapsulationAlgorithm;
    use xml_sec::xmldsig::{DigestAlgorithm, SignatureAlgorithm};
    use xml_sec::xmlenc::{
        DataEncryptionAlgorithm, KeyTransportAlgorithm, KeyWrapAlgorithm, OaepDigestAlgorithm,
    };

    let uri = item.detail.as_str();
    let algorithm = SignatureAlgorithm::from_uri(uri).is_some_and(|a| a.uri() == uri)
        || DigestAlgorithm::from_uri(uri).is_some_and(|a| a.uri() == uri)
        || C14nAlgorithm::from_uri(uri).is_some()
        || DataEncryptionAlgorithm::from_uri(uri).is_ok_and(|a| a.uri() == uri)
        || KeyTransportAlgorithm::from_uri(uri).is_ok_and(|a| a.uri() == uri)
        || KeyWrapAlgorithm::from_uri(uri).is_ok_and(|a| a.uri() == uri)
        || KeyAgreementAlgorithm::from_uri(uri).is_some()
        || KeyDerivationAlgorithm::from_uri(uri).is_some()
        || KeyEncapsulationAlgorithm::from_uri(uri).is_some()
        || OaepDigestAlgorithm::from_mgf_uri(uri).is_some();
    algorithm
        || match item.name.as_str() {
            "xmlSecHrefBase64" | "xmlSecHrefEnveloped" | "xmlSecXPath2Ns" | "xmlSecXPathNs" => {
                transform_uri_parses(uri)
            }
            "xmlSecHrefRelationship" => relationship_uri_parses(uri),
            "xmlSecHrefDEREncodedKeyValue"
            | "xmlSecHrefDSAKeyValue"
            | "xmlSecHrefECKeyValue"
            | "xmlSecHrefRSAKeyValue"
            | "xmlSecHrefDHKeyValue"
            | "xmlSecHrefRawX509Cert"
            | "xmlSecHrefX509Data"
            | "xmlSecHrefPGPData"
            | "xmlSecHrefSPKIData" => key_info_uri_reads(item.name.as_str(), uri),
            "xmlSecHrefEncryptedKey" => encrypted_key_uri_parses(uri),
            "xmlSecHrefDerivedKey" => derived_key_uri_parses(uri),
            "xmlSecHrefAESKeyValue"
            | "xmlSecHrefHMACKeyValue"
            | "xmlSecHrefCamelliaKeyValue"
            | "xmlSecHrefChaCha20KeyValue"
            | "xmlSecHrefDESKeyValue" => key_store_value_reads(uri),
            _ => false,
        }
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
fn relationship_uri_parses(uri: &str) -> bool {
    let xml = format!(
        "<Transforms xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><Transform Algorithm=\"{uri}\"><RelationshipReference xmlns=\"http://schemas.openxmlformats.org/package/2006/digital-signature\" SourceId=\"rId1\"/></Transform><Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></Transforms>"
    );
    let document = roxmltree::Document::parse(&xml).unwrap();
    xml_sec::xmldsig::parse_transforms(document.root_element()).is_ok_and(|transforms| {
        matches!(&transforms[0], xml_sec::xmldsig::Transform::Relationship(selectors) if selectors == &[xml_sec::xmldsig::RelationshipSelector::SourceId("rId1".into())])
    })
}

/// Whether an xmlsec key store holding a key value element named by the
/// fragment of `uri`, in the xmlsec namespace, loads.
#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
fn key_store_value_reads(uri: &str) -> bool {
    let (namespace, element) = uri.split_once('#').expect("a fragment names the element");
    // A Triple-DES key is 24 octets; the others take 32.
    let value = if element == "DESKeyValue" {
        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"
    } else {
        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
    };
    let xml = format!(
        "<Keys xmlns=\"{namespace}\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyName>k</KeyName><KeyValue><{element} xmlns=\"{namespace}\">{value}</{element}></KeyValue></KeyInfo></Keys>"
    );
    xml_sec::key_manager::KeyInventory::from_xml_bytes(
        xml.as_bytes(),
        &xml_sec::policy::VerificationPolicy::default(),
        xml_sec::XmlBackend::default(),
    )
    .is_ok_and(|inventory| inventory.entry_count() == 1)
}

/// Whether a `DerivedKey` element in the namespace `uri` names parses; the
/// XML Encryption 1.1 namespace ends with its `#`.
#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
fn derived_key_uri_parses(uri: &str) -> bool {
    let split = uri.rfind('#').expect("a fragment names the element") + 1;
    let (namespace, element) = uri.split_at(split);
    let xml = format!(
        "<{element} xmlns=\"{namespace}\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><KeyDerivationMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#pbkdf2\"><PBKDF2-params><Salt><Specified>AAECAwQFBgc=</Specified></Salt><IterationCount>1000</IterationCount><KeyLength>16</KeyLength><PRF Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/></PBKDF2-params></KeyDerivationMethod><MasterKeyName>m</MasterKeyName></{element}>"
    );
    let document = roxmltree::Document::parse(&xml).unwrap();
    xml_sec::xmlenc::DerivedKey::from_element(
        document.root_element(),
        &xml_sec::policy::DecryptionPolicy::default(),
    )
    .is_ok()
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
fn transform_uri_parses(uri: &str) -> bool {
    let parameter = match uri {
        "http://www.w3.org/TR/1999/REC-xpath-19991116" => {
            "<XPath xmlns=\"http://www.w3.org/2000/09/xmldsig#\">true()</XPath>"
        }
        "http://www.w3.org/2002/06/xmldsig-filter2" => {
            "<XPath xmlns=\"http://www.w3.org/2002/06/xmldsig-filter2\" Filter=\"intersect\">true()</XPath>"
        }
        _ => "",
    };
    let xml = format!(
        "<Transforms xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><Transform Algorithm=\"{uri}\">{parameter}</Transform></Transforms>"
    );
    let document = roxmltree::Document::parse(&xml).unwrap();
    xml_sec::xmldsig::transforms::parse_transforms(document.root_element())
        .is_ok_and(|transforms| transforms.len() == 1)
}

/// Whether the core reads a `KeyInfo` child of the type `uri` names into a key
/// source; an element it skips, or a key value it does not know, is no source.
#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
fn key_info_uri_reads(name: &str, uri: &str) -> bool {
    use xml_sec::xmldsig::{KeyInfoSource, KeyValueInfo};
    const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
    const DS11: &str = "http://www.w3.org/2009/xmldsig11#";
    const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
    let (element, child) = match name {
        "xmlSecHrefDEREncodedKeyValue" => (
            format!("{DS11}DEREncodedKeyValue"),
            "<dsig11:DEREncodedKeyValue>AQIDBA==</dsig11:DEREncodedKeyValue>",
        ),
        "xmlSecHrefDSAKeyValue" => (
            format!("{DS}DSAKeyValue"),
            "<KeyValue><DSAKeyValue><Y>AQ==</Y></DSAKeyValue></KeyValue>",
        ),
        "xmlSecHrefECKeyValue" => (
            format!("{DS11}ECKeyValue"),
            "<KeyValue><dsig11:ECKeyValue><dsig11:NamedCurve URI=\"urn:oid:1.2.840.10045.3.1.7\"/><dsig11:PublicKey>BJ/yaXNlq4FRObyJCBhb5jAz8GVzinK3bBGLjSDfjbJwNfydtgjnlS4EsDmxSRhWyJWq6GIqy5wvnaiARK04uB4=</dsig11:PublicKey></dsig11:ECKeyValue></KeyValue>",
        ),
        "xmlSecHrefRSAKeyValue" => (
            format!("{DS}RSAKeyValue"),
            "<KeyValue><RSAKeyValue><Modulus>AQAB</Modulus><Exponent>AQAB</Exponent></RSAKeyValue></KeyValue>",
        ),
        "xmlSecHrefDHKeyValue" => (
            format!("{XENC}DHKeyValue"),
            "<KeyValue><xenc:DHKeyValue><xenc:P>Iw==</xenc:P><xenc:Q>Cw==</xenc:Q><xenc:Generator>Ag==</xenc:Generator><xenc:Public>BA==</xenc:Public></xenc:DHKeyValue></KeyValue>",
        ),
        "xmlSecHrefRawX509Cert" => {
            assert_eq!(uri, format!("{DS}rawX509Certificate"));
            return retrieval_method_type_parses(uri);
        }
        "xmlSecHrefX509Data" => (format!("{DS}X509Data"), "<X509Data/>"),
        "xmlSecHrefPGPData" => (
            format!("{DS}PGPData"),
            "<PGPData><PGPKeyID>AQ==</PGPKeyID></PGPData>",
        ),
        "xmlSecHrefSPKIData" => (
            format!("{DS}SPKIData"),
            "<SPKIData><SPKISexp>AQ==</SPKISexp></SPKIData>",
        ),
        _ => unreachable!(),
    };
    assert_eq!(uri, element, "{name} names the element it types");
    let xml = format!(
        "<KeyInfo xmlns=\"{DS}\" xmlns:dsig11=\"{DS11}\" xmlns:xenc=\"{XENC}\">{child}</KeyInfo>"
    );
    let document = roxmltree::Document::parse(&xml).unwrap();
    xml_sec::xmldsig::parse_key_info(document.root_element()).is_ok_and(|info| {
        info.sources.len() == 1
            && !matches!(
                info.sources[0],
                KeyInfoSource::KeyValue(KeyValueInfo::Unsupported { .. })
            )
    })
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
fn retrieval_method_type_parses(uri: &str) -> bool {
    let xml = format!(
        "<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><RetrievalMethod URI=\"#key\" Type=\"{uri}\"/></KeyInfo>"
    );
    let document = roxmltree::Document::parse(&xml).unwrap();
    xml_sec::xmldsig::parse_key_info(document.root_element()).is_ok()
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
fn encrypted_key_uri_parses(uri: &str) -> bool {
    assert_eq!(uri, "http://www.w3.org/2001/04/xmlenc#EncryptedKey");
    let xml = r#"<EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/><ds:KeyInfo><EncryptedKey><EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes128"/><CipherData><CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</CipherValue></CipherData></EncryptedKey></ds:KeyInfo><CipherData><CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</CipherValue></CipherData></EncryptedData>"#;
    xml_sec::xmlenc::parse_encrypted_data(xml).is_ok_and(|data| data.encrypted_keys.len() == 1)
}

#[cfg(feature = "xmldsig")]
#[test]
fn opc_relationship_contract_executes() {
    // The ledger's OPC claim proves actual transform execution, not URI
    // recognition alone; full edition/signature interoperability lives in its
    // dedicated integration suite.
    use xml_sec::c14n::{C14nAlgorithm, C14nMode};
    use xml_sec::xmldsig::{
        NodeSet, RelationshipSelector, Transform, TransformData, execute_transforms,
    };
    assert_eq!(
        xml_sec::policy::VerificationPolicy::default()
            .transforms
            .opc_relationship_edition,
        xml_sec::policy::OpcRelationshipEdition::Ecma2021
    );
    let xml = "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"RID\" Type=\"urn:t\" Target=\"a\"/></Relationships>";
    let document = xml_sec::Document::parse(xml).unwrap();
    let chain = [
        Transform::Relationship(vec![RelationshipSelector::SourceType("URN:T".into())]),
        Transform::C14n(C14nAlgorithm::new(C14nMode::Inclusive1_0, false)),
    ];
    let output = execute_transforms(
        document.root_element(),
        TransformData::NodeSet(NodeSet::entire_document_with_comments(&document).unwrap()),
        &chain,
    )
    .unwrap();
    assert_eq!(output, b"<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"RID\" Target=\"a\" TargetMode=\"Internal\" Type=\"urn:t\"></Relationship></Relationships>");
}

#[cfg(feature = "xmldsig")]
#[test]
fn xslt_transform_contract_executes() {
    // The XSLT claim is the executed transform of an xslt build, refused by URI otherwise.
    let ledger = ledger();
    let item = ledger
        .items
        .iter()
        .find(|item| item.name == "xmlSecHrefXslt")
        .expect("XSLT URI must remain inventoried");
    assert_eq!(item.classification, "feature-gated-xslt-uri");
    let document = xml_sec::Document::parse(concat!(
        r#"<Transforms xmlns="http://www.w3.org/2000/09/xmldsig#">"#,
        r#"<Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116">"#,
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">"#,
        r#"<xsl:output method="text"/><xsl:template match="/">"#,
        r#"<xsl:value-of select="count(//item)"/></xsl:template></xsl:stylesheet>"#,
        r#"</Transform></Transforms>"#
    ))
    .unwrap();
    let chain = xml_sec::xmldsig::parse_transforms(document.root_element());
    #[cfg(feature = "xslt")]
    {
        let input = xml_sec::Document::parse("<root><item/><item/></root>").unwrap();
        let output = xml_sec::xmldsig::execute_transforms(
            input.root_element(),
            xml_sec::xmldsig::TransformData::NodeSet(
                xml_sec::xmldsig::NodeSet::entire_document_without_comments(&input).unwrap(),
            ),
            &chain.expect("an xslt build parses the transform"),
        )
        .unwrap();
        assert_eq!(output, b"2");
    }
    #[cfg(not(feature = "xslt"))]
    assert!(matches!(
        chain,
        Err(xml_sec::xmldsig::TransformError::UnsupportedTransform(uri))
            if uri == "http://www.w3.org/TR/1999/REC-xslt-19991116"
    ));
}

#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
#[test]
fn modern_profile_only_claims_are_left_out_of_the_default_policies() {
    // The default policies decide between the native and the profile-only
    // modern mechanisms: every URI classified native that a policy check
    // governs is admitted by the default policies, and every modern URI
    // classified profile-only is refused by them, whatever flag or allowlist
    // the check consults.
    let ledger = ledger();
    let mut gated_items = 0;
    for item in &ledger.items {
        let id = item_id(item);
        let admitted = default_policies_admit(&item.detail);
        match item.classification.as_str() {
            "native-supported-uri" | "native-rsa-pss-uri" => {
                assert_ne!(
                    admitted,
                    Some(false),
                    "{id} is refused by the default policies"
                );
            }
            "policy-gated-modern-uri" => {
                assert_eq!(
                    admitted,
                    Some(false),
                    "{id} is admitted by the default policies"
                );
                gated_items += 1;
            }
            _ => {}
        }
    }
    assert_eq!(gated_items, 22);
}

/// Whether the default policies admit the algorithm `uri` names in some role
/// it has (a role is admitted when every check of it passes: an AES-CBC URI
/// is a content cipher by default and a CBC key wrap only by permission);
/// `None` when no policy check governs it.
#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
fn default_policies_admit(uri: &str) -> Option<bool> {
    use xml_sec::policy::{
        DecryptionPolicy, EncryptionPolicy, KeyAgreementAlgorithm, KeyEstablishmentPolicy,
        SigningPolicy, VerificationPolicy,
    };
    use xml_sec::provider::KeyEncapsulationAlgorithm;
    use xml_sec::xmldsig::SignatureAlgorithm;
    use xml_sec::xmlenc::{DataEncryptionAlgorithm, KeyWrapAlgorithm};
    let mut roles = Vec::new();
    if let Some(algorithm) = SignatureAlgorithm::from_uri(uri) {
        roles.push(
            VerificationPolicy::default()
                .check_signature_algorithm(algorithm)
                .is_ok()
                && SigningPolicy::default()
                    .check_signature_algorithm(algorithm)
                    .is_ok(),
        );
    }
    if let Ok(algorithm) = DataEncryptionAlgorithm::from_uri(uri) {
        roles.push(
            EncryptionPolicy::default()
                .check_data_algorithm(algorithm)
                .is_ok()
                && DecryptionPolicy::default()
                    .check_data_algorithm(algorithm)
                    .is_ok(),
        );
    }
    if let Ok(algorithm) = KeyWrapAlgorithm::from_uri(uri) {
        roles.push(
            EncryptionPolicy::default()
                .check_key_wrap_algorithm(algorithm)
                .is_ok()
                && DecryptionPolicy::default()
                    .check_key_wrap_algorithm(algorithm)
                    .is_ok(),
        );
    }
    if let Some(algorithm) = KeyAgreementAlgorithm::from_uri(uri) {
        roles.push(
            KeyEstablishmentPolicy::default()
                .check_agreement(algorithm)
                .is_ok(),
        );
    }
    if let Some(algorithm) = KeyEncapsulationAlgorithm::from_uri(uri) {
        roles.push(
            KeyEstablishmentPolicy::default()
                .check_encapsulation(algorithm)
                .is_ok(),
        );
    }
    (!roles.is_empty()).then(|| roles.into_iter().any(|admitted| admitted))
}

/// Every item the ledger classifies profile-only.
#[cfg(feature = "xmldsig")]
const PROFILE_ONLY_ITEMS: [&str; 50] = [
    "xmlSecHrefRelationship",
    "xmlSecHrefDsaSha1",
    "xmlSecHrefEcdsaSha1",
    "xmlSecHrefHmacSha1",
    "xmlSecHrefRsaSha1",
    "xmlSecHrefRsaPssSha1",
    "xmlSecHrefAes192Cbc",
    "xmlSecHrefAes192Gcm",
    "xmlSecHrefKWAes192",
    "xmlSecHrefDes3Cbc",
    "xmlSecHrefKWDes3",
    "xmlSecHrefRsaPkcs1",
    "xmlSecHrefMd5",
    "xmlSecHrefRipemd160",
    "xmlSecHrefRsaMd5",
    "xmlSecHrefRsaRipemd160",
    "xmlSecHrefHmacMd5",
    "xmlSecHrefHmacRipemd160",
    "xmlSecHrefEcdsaRipemd160",
    "xmlSecHrefDESKeyValue",
    "xmlSecHrefXslt",
    // Ciphers and key transport the default policies leave out.
    "xmlSecHrefCamellia128Cbc",
    "xmlSecHrefCamellia192Cbc",
    "xmlSecHrefCamellia256Cbc",
    "xmlSecHrefKWCamellia128",
    "xmlSecHrefKWCamellia192",
    "xmlSecHrefKWCamellia256",
    "xmlSecHrefChaCha20",
    "xmlSecHrefChaCha20Poly1305",
    "xmlSecHrefMLKEM512",
    "xmlSecHrefMLKEM768",
    "xmlSecHrefMLKEM1024",
    // Post-quantum signatures and agreements the default policies refuse.
    "xmlSecHrefMLDSA44",
    "xmlSecHrefMLDSA65",
    "xmlSecHrefMLDSA87",
    "xmlSecHrefSLHDSA_SHA2_128f",
    "xmlSecHrefSLHDSA_SHA2_128s",
    "xmlSecHrefSLHDSA_SHA2_192f",
    "xmlSecHrefSLHDSA_SHA2_192s",
    "xmlSecHrefSLHDSA_SHA2_256f",
    "xmlSecHrefSLHDSA_SHA2_256s",
    "xmlSecHrefDhEs",
    "xmlSecHrefX448",
    // The Triple-DES key option of builds with the legacy algorithms.
    "--des-key",
    // libxmlsec1 limits the command maps onto the profile's resources.
    "--max-key-info-children",
    "--max-references",
    "--max-transforms",
    "--max-x509-data-children",
    "--xpath-ops-limit",
    "--uri-read-bytes-limit",
];

#[cfg(feature = "xmldsig")]
#[test]
fn legacy_algorithm_claims_are_policy_gated() {
    // Legacy algorithms and the OPC edition contract are independently selected
    // by compiled policy; OPC compatibility is not a cryptographic downgrade.
    let ledger = ledger();
    let actual: BTreeSet<_> = ledger
        .items
        .iter()
        .filter(|item| classification(&ledger, item).outcome == "compatibility-profile-only")
        .map(|item| item.name.as_str())
        .collect();
    assert_eq!(actual, BTreeSet::from(PROFILE_ONLY_ITEMS));

    let sha1 = ledger
        .items
        .iter()
        .find(|item| item.name == "xmlSecHrefSha1")
        .expect("SHA-1 digest URI must remain inventoried");
    let sha1_classification = classification(&ledger, sha1);
    assert_eq!(sha1_classification.outcome, "behavior-compatible");
    assert!(
        sha1_classification
            .rationale
            .contains("secure signing defaults")
    );
    assert!(
        xml_sec::policy::VerificationPolicy::default()
            .digest_algorithms
            .is_none()
    );
    assert!(!xml_sec::xmldsig::DigestAlgorithm::Sha1.signing_allowed());

    let fixture = std::fs::read_to_string(
        "tests/fixtures/xmldsig/xmldsig11-interop-2012/signature-enveloping-p256_sha1.xml",
    )
    .expect("SHA-1 interoperability fixture must be readable");
    let mut verification_policy = xml_sec::policy::VerificationPolicy::default();
    verification_policy.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
    verification_policy
        .key_trust
        .allowed_legacy_signature_algorithms
        .insert(xml_sec::xmldsig::SignatureAlgorithm::EcdsaSha1);
    let resolver = xml_sec::xmldsig::DefaultKeyResolver::default();
    let result = xml_sec::xmldsig::VerifyContext::new()
        .key_resolver(&resolver)
        .policy(verification_policy)
        .verify(&fixture)
        .expect("explicit compatibility policy must execute SHA-1 verification");
    assert_eq!(result.status, xml_sec::xmldsig::DsigStatus::Valid);

    // Template construction exists only where signing is compiled.
    #[cfg(feature = "xmldsig-sign")]
    {
        let builder = xml_sec::xmldsig::SignatureBuilder::new(
            xml_sec::c14n::C14nAlgorithm::new(xml_sec::c14n::C14nMode::Exclusive1_0, false),
            xml_sec::xmldsig::SignatureAlgorithm::RsaSha1,
        )
        .add_reference(
            xml_sec::xmldsig::ReferenceBuilder::new(xml_sec::xmldsig::DigestAlgorithm::Sha1)
                .uri(""),
        );
        assert!(builder.build_template().is_err());
        let signing_policy = xml_sec::policy::SigningPolicy {
            signature_algorithms: Some(std::collections::BTreeSet::from([
                xml_sec::xmldsig::SignatureAlgorithm::RsaSha1,
            ])),
            digest_algorithms: Some(std::collections::BTreeSet::from([
                xml_sec::xmldsig::DigestAlgorithm::Sha1,
            ])),
            ..xml_sec::policy::SigningPolicy::default()
        };
        builder
            .build_template_with_policy(&signing_policy)
            .expect("explicit compatibility policy must enable SHA-1 template construction");
    }
}

#[cfg(feature = "xmldsig")]
#[test]
fn xpath_claims_record_libxmlsec_here_compatibility() {
    // URI support is native, but the donor's non-standard here() binding is explicit opt-in.
    let ledger = ledger();
    for name in ["xmlSecXPathNs", "xmlSecXPath2Ns"] {
        let item = ledger
            .items
            .iter()
            .find(|item| item.name == name)
            .unwrap_or_else(|| panic!("{name} must remain inventoried"));
        let classification = classification(&ledger, item);
        assert_eq!(item.classification, "native-xpath-uri");
        assert_eq!(classification.outcome, "behavior-compatible");
        assert!(classification.rationale.contains("XmlSecLegacy"));
    }
    assert_eq!(
        xml_sec::xmldsig::XPathHereSemantics::default(),
        xml_sec::xmldsig::XPathHereSemantics::Specification
    );
}

#[test]
fn backend_surface_distinguishes_provider_capabilities_from_unimplemented_apis() {
    // Donor backend symbols are supported only when the native provider has that capability.
    let ledger = ledger();
    let provider_limited: Vec<_> = ledger
        .items
        .iter()
        .filter(|item| {
            item.kind == "backend-api"
                && classification(&ledger, item).outcome == "provider-limited"
        })
        .collect();
    assert!(!provider_limited.is_empty());
    assert!(
        provider_limited
            .iter()
            .all(|item| item.name.contains("Transform"))
    );

    // A backend transform getter is provider-limited exactly when the
    // algorithm URI of the same name is claimed for the native API, so the
    // two classifications cannot drift apart.
    let claimed: BTreeSet<&str> = ledger
        .items
        .iter()
        .filter(|item| {
            item.kind == "algorithm-uri"
                && matches!(
                    classification(&ledger, item).outcome.as_str(),
                    "behavior-compatible" | "compatibility-profile-only"
                )
        })
        .map(|item| item.name.as_str())
        .collect();
    let algorithm = |name: &str| -> Option<String> {
        let rest = name.strip_prefix("xmlSec")?.strip_suffix("GetKlass")?;
        ["GCrypt", "GnuTLS", "MSCng", "MSCrypto", "Nss", "OpenSSL"]
            .iter()
            .find_map(|backend| rest.strip_prefix(backend)?.strip_prefix("Transform"))
            .filter(|algorithm| !algorithm.is_empty())
            .map(str::to_owned)
    };
    let mut getters = 0;
    for item in ledger
        .items
        .iter()
        .filter(|item| item.kind == "backend-api")
    {
        let Some(algorithm) = algorithm(&item.name) else {
            continue;
        };
        getters += 1;
        let href = format!("xmlSecHref{algorithm}");
        let expected = if claimed.contains(href.as_str()) {
            "provider-limited"
        } else {
            "intentionally-unsupported"
        };
        assert_eq!(
            classification(&ledger, item).outcome,
            expected,
            "{} ({href})",
            item.name
        );
    }
    assert!(getters > provider_limited.len());

    assert!(ledger.items.iter().any(|item| {
        item.kind == "backend-api"
            && item.name.contains("Gost")
            && classification(&ledger, item).outcome == "intentionally-unsupported"
    }));
}

#[test]
fn backend_source_tier_is_not_claimed() {
    // The backend-specific source tier is decided as not claimed: no backend
    // header ships, so a backend call fails to compile rather than reaching an
    // alias, and the ledger states that for every item of a backend header
    // instead of leaving it a planned target.
    let ledger = ledger();
    let include = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/xml-sec-xmlsec1/include/xmlsec");
    for backend in BACKEND_HEADERS {
        assert!(
            !include.join(backend).exists(),
            "the {backend} backend header directory must not ship"
        );
    }
    let backend_items: Vec<_> = ledger
        .items
        .iter()
        .filter(|item| from_backend_header(item))
        .collect();
    assert_eq!(backend_items.len(), 3_000);
    for item in &backend_items {
        let expected = if item.classification == "backend-provider-transform-surface" {
            "provider-limited"
        } else {
            assert_eq!(
                item.classification,
                "backend-specific-surface",
                "{}",
                item_id(item)
            );
            "intentionally-unsupported"
        };
        assert_eq!(
            classification(&ledger, item).outcome,
            expected,
            "{}",
            item_id(item)
        );
    }
    // A backend function never reaches the library's headers under its name.
    let headers = compatible_headers();
    let declared: BTreeSet<_> = headers
        .iter()
        .flat_map(|(_, text)| exported_words(text))
        .collect();
    for item in backend_items
        .iter()
        .filter(|item| item.kind == "backend-api")
    {
        assert!(
            !declared.contains(item.name.as_str()),
            "{} is declared by a libxmlsec1-compatible header",
            item.name
        );
    }
}

#[test]
fn c_layer_exclusions_are_explicit() {
    // Functions the library does not offer are replaced by a note in its
    // headers, so a program using one fails to compile under its name; the
    // internal exports of libxmlsec1's crypto libraries are declared nowhere.
    let ledger = ledger();
    let headers = compatible_headers();
    let not_offered: Vec<_> = ledger
        .items
        .iter()
        .filter(|item| item.classification == "not-offered-c-surface")
        .collect();
    // Eight functions, three of them also in master's deprecated form.
    assert_eq!(not_offered.len(), 11);
    for item in not_offered {
        assert_eq!(
            classification(&ledger, item).outcome,
            "intentionally-unsupported"
        );
        let header = item
            .source
            .strip_prefix("include/xmlsec/")
            .expect("a generic libxmlsec1 header");
        let (_, text) = headers
            .iter()
            .find(|(name, _)| name == header)
            .unwrap_or_else(|| panic!("{header} is shipped"));
        assert!(!declares(text, &item.name), "{} is declared", item.name);
        assert!(
            text.contains(&format!("/* {} is not offered: ", item.name)),
            "{header} has no note for {}",
            item.name
        );
    }
    let internal: Vec<_> = ledger
        .items
        .iter()
        .filter(|item| item.kind == "internal-export")
        .collect();
    assert_eq!(internal.len(), 69);
    let declared: BTreeSet<_> = headers
        .iter()
        .flat_map(|(_, text)| exported_words(text))
        .collect();
    for item in internal {
        assert_eq!(item.classification, "internal-crypto-export");
        assert_eq!(
            classification(&ledger, item).outcome,
            "intentionally-unsupported"
        );
        assert!(
            !declared.contains(item.name.as_str()),
            "internal export {} is declared",
            item.name
        );
    }
}

#[test]
fn donor_declarations_are_extracted_without_truncation() {
    // Representative aliases, enums, macros, and defines guard each lexical extractor.
    let ledger = ledger();
    for alias in ["xmlSecSize", "xmlSecByte", "xmlSecKey", "xmlSecKeyPtr"] {
        assert!(
            ledger
                .items
                .iter()
                .any(|item| item.kind == "typedef" && item.name == alias)
        );
    }
    for enum_name in ["xmlSecDSigReferenceOrigin", "xmlSecEncCtxMode"] {
        assert!(
            ledger
                .items
                .iter()
                .any(|item| item.kind == "enum" && item.name == enum_name)
        );
    }
    let assertion = ledger
        .items
        .iter()
        .find(|item| item.kind == "macro" && item.name == "xmlSecAssert")
        .expect("xmlSecAssert macro must be inventoried");
    assert!(assertion.detail.contains("xmlSecError"));
    assert!(
        !ledger
            .items
            .iter()
            .any(|item| item.kind == "build-define" && item.name == "XMLSEC_CRYPTO_CFLAGS")
    );

    for define in [
        "XMLSEC_CRYPTO_DYNAMIC_LOADING",
        "XMLSEC_DL_LIBLTDL",
        "XMLSEC_OPENSSL3_ENGINES",
        "XMLSEC_STATIC",
    ] {
        assert!(
            ledger
                .items
                .iter()
                .any(|item| { item.kind == "build-define" && item.name == define }),
            "missing compiler define {define}"
        );
    }
    for option in ["--output", "--privkey-pem", "--pubkey-pem"] {
        let item = ledger
            .items
            .iter()
            .find(|item| item.kind == "cli-option" && item.name == option)
            .unwrap_or_else(|| panic!("missing CLI option {option}"));
        assert!(item.detail.contains("xmlSecAppCmdLineParamType"));
        assert!(item.detail.contains("xmlSecAppCmdLineParamFlag"));
    }

    let guarded_x509 = ledger
        .items
        .iter()
        .find(|item| item.name == "xmlSecGCryptAppKeyCertLoad")
        .expect("guarded X.509 API must be inventoried");
    assert!(
        guarded_x509
            .conditions
            .iter()
            .any(|condition| condition == "#ifndef XMLSEC_NO_X509")
    );
}

#[test]
fn conditional_macro_variants_and_class_ids_are_complete() {
    // Conditional definitions and multiline class aliases must all remain drift-visible.
    let ledger = ledger();
    let export_variants: Vec<_> = ledger
        .items
        .iter()
        .filter(|item| item.kind == "macro" && item.name == "XMLSEC_EXPORT")
        .collect();
    // Each build defines them in its own header, master also without the
    // visibility attribute.
    for (build, count) in [("release", 6), ("master", 7)] {
        let variants: Vec<_> = export_variants
            .iter()
            .filter(|item| item.only_in.as_deref() == Some(build))
            .collect();
        assert_eq!(variants.len(), count, "{build}");
        for storage in ["dllexport", "dllimport"] {
            assert!(
                variants.iter().any(|item| item.detail.contains(storage)),
                "{build}: {storage}"
            );
        }
    }
    assert_eq!(export_variants.len(), 13, "no variant belongs to both");

    for macro_item in ledger.items.iter().filter(|item| {
        item.kind == "macro"
            && item.name.ends_with("Id")
            && !item.detail.contains(&format!("{}(", item.name))
    }) {
        assert!(
            ledger.items.iter().any(|item| {
                item.kind == "class-id"
                    && item.name == macro_item.name
                    && item.source == macro_item.source
                    && item.conditions == macro_item.conditions
            }),
            "{}",
            item_id(macro_item)
        );
    }
}

#[test]
fn registry_inventory_covers_complete_id_families() {
    // Lookup and lifecycle functions are registry surface just like registration functions.
    let ledger = ledger();
    for name in [
        "xmlSecKeyDataIdsGet",
        "xmlSecKeyDataIdsGetEnabled",
        "xmlSecKeyDataIdsInit",
        "xmlSecKeyDataIdsShutdown",
        "xmlSecKeyDataIdsRegisterDefault",
        "xmlSecKeyDataIdsRegister",
        "xmlSecKeyDataIdsRegisterDisabled",
        "xmlSecKeyDataIdsIsEnabled",
        "xmlSecTransformIdsGet",
        "xmlSecTransformIdsInit",
        "xmlSecTransformIdsShutdown",
        "xmlSecTransformIdsRegisterDefault",
        "xmlSecTransformIdsRegister",
        "xmlSecTransformIdsRegisterDisabled",
        "xmlSecTransformIdsIsEnabled",
        "xmlSecTransformIdsGetEnabled",
    ] {
        assert!(
            ledger
                .items
                .iter()
                .any(|item| item.kind == "registry" && item.name == name),
            "{name}"
        );
    }
}

#[test]
fn configured_header_contains_installed_version_values() {
    // The ledger represents configured version.h values rather than Autoconf
    // placeholders, and they are the version the master build declares.
    let ledger = ledger();
    let macros: BTreeMap<_, _> = ledger
        .items
        .iter()
        .filter(|item| item.kind == "macro" && item.source == "include/xmlsec/version.h.in")
        .map(|item| (item.name.as_str(), item.detail.as_str()))
        .collect();
    let version = ledger.upstream.master.as_str();
    let parts: Vec<u32> = version
        .split('.')
        .map(|part| part.parse().expect("numeric version part"))
        .collect();
    let [major, minor, subminor] = parts[..] else {
        panic!("three-part version {version}");
    };
    assert!(macros["XMLSEC_VERSION"].ends_with(&format!(" \"{version}\"")));
    assert!(macros["XMLSEC_VERSION_MAJOR"].ends_with(&format!(" {major}")));
    assert!(macros["XMLSEC_VERSION_MINOR"].ends_with(&format!(" {minor}")));
    assert!(macros["XMLSEC_VERSION_SUBMINOR"].ends_with(&format!(" {subminor}")));
    let info = major * 10_000 + minor * 100 + subminor;
    assert!(macros["XMLSEC_VERSION_INFO"].ends_with(&format!(" \"{info}:0:0\"")));
    assert!(macros.values().all(|detail| !detail.contains('@')));
}

#[test]
fn planned_surface_is_never_reported_as_supported() {
    // All unimplemented parity targets must remain explicit, not silently omitted.
    let ledger = ledger();
    let planned: Vec<_> = ledger
        .items
        .iter()
        .filter(|item| classification(&ledger, item).outcome == "planned")
        .collect();
    assert!(!planned.is_empty());
    assert!(planned.iter().any(|item| item.kind == "cli-option"));
    assert!(planned.iter().any(|item| item.kind == "algorithm-uri"));
    assert!(planned.iter().any(|item| item.kind == "test-family"));
    // Every function the headers declare is defined; the klasses no
    // provider implements yet stay planned.
    assert!(planned.iter().any(|item| item.kind == "class-id"));
    assert!(!planned.iter().any(|item| item.kind == "export-function"));
}

#[test]
fn phaos_xmldsig_family_is_exhaustively_classified() {
    // The family claim remains honest while the dedicated integration suite
    // accounts for every vector and exposes unsupported dependencies exactly.
    let ledger = ledger();
    let families: Vec<_> = ledger
        .items
        .iter()
        .filter(|item| item.kind == "test-family" && item.name == "phaos-xmldsig-three")
        .collect();
    assert_eq!(
        families.len(),
        1,
        "Phaos XMLDSig family must appear exactly once in the upstream inventory"
    );
    let family = families[0];
    let classification = classification(&ledger, family);
    assert_eq!(family.classification, "phaos-xmldsig-exhaustive");
    assert_eq!(classification.outcome, "planned");
    assert_eq!(classification.evidence, "phaos-xmldsig-tests");

    let suite = include_str!("phaos_interop.rs");
    assert!(suite.contains("every_phaos_signature_is_classified_once"));
    assert!(suite.contains("executes_every_phaos_signature_through_the_public_pipeline"));
}

#[test]
fn xmldsig_second_edition_family_is_exhaustively_classified() {
    // The family inventory is backed by exact positive and unsupported
    // outcomes for every signed vector and generation template.
    let ledger = ledger();
    let families: Vec<_> = ledger
        .items
        .iter()
        .filter(|item| item.kind == "test-family" && item.name == "xmldsig2ed-tests")
        .collect();
    assert_eq!(families.len(), 1);
    let family = families[0];
    let classification = classification(&ledger, family);
    assert_eq!(family.classification, "xmldsig2ed-exhaustive");
    assert_eq!(classification.outcome, "planned");
    assert_eq!(classification.evidence, "xmldsig2ed-tests");

    let suite = include_str!("donor_interop_suite.rs");
    assert!(
        suite.contains("complete_second_edition_verification_corpus_is_classified_and_executed")
    );
    assert!(suite.contains(
        "second_edition_template_materializes_its_canonicalization_and_signs_detached_xml"
    ));
}

/// Every runtime command is a complete, behavior-compatible donor entry.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn assert_cli_commands_match(ledger: &Ledger) {
    let runtime_commands: BTreeSet<_> = cli_args::Command::ALL
        .iter()
        .map(|command| command.canonical_name())
        .collect();
    let ledger_commands: BTreeSet<_> = ledger
        .items
        .iter()
        .filter(|item| item.kind == "cli-command" && !item.name.starts_with("--"))
        .map(|item| item.name.as_str())
        .collect();
    assert_eq!(runtime_commands, ledger_commands);

    for item in ledger
        .items
        .iter()
        .filter(|item| item.kind == "cli-command" && !item.name.starts_with("--"))
    {
        assert!(
            runtime_commands.contains(item.name.as_str()),
            "missing runtime command {}",
            item.name
        );
        assert_eq!(classification(ledger, item).outcome, "behavior-compatible");
    }
}

/// Donor exit statuses keep their classification and numeric code.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn assert_cli_exit_statuses_match(ledger: &Ledger) {
    let ledger_statuses: BTreeSet<_> = ledger
        .items
        .iter()
        .filter(|item| item.kind == "cli-exit-status")
        .map(|item| item.name.as_str())
        .collect();
    assert_eq!(
        ledger_statuses,
        BTreeSet::from(["failure", "success", "unknown-command"])
    );

    for (status, outcome, code) in [
        ("success", "behavior-compatible", 0),
        ("failure", "behavior-compatible", 1),
        ("unknown-command", "behavior-compatible", 1),
    ] {
        let item = ledger
            .items
            .iter()
            .find(|item| item.kind == "cli-exit-status" && item.name == status)
            .unwrap_or_else(|| panic!("missing CLI status {status}"));
        assert_eq!(classification(ledger, item).outcome, outcome);
        assert_eq!(item.exit_code, Some(code), "wrong exit code for {status}");
    }
}

/// The options some command of the xmlsec1 command accepts, by canonical
/// name: the command option lists are what each command implements.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn offered_cli_options() -> BTreeSet<&'static str> {
    [
        cli_args::GENERIC_OPTIONS,
        cli_args::SIGN_OPTIONS,
        cli_args::VERIFY_OPTIONS,
        cli_args::ENCRYPT_OPTIONS,
        cli_args::DECRYPT_OPTIONS,
        cli_args::KEYS_OPTIONS,
    ]
    .concat()
    .into_iter()
    .collect()
}

/// The canonical name of the donor option `name` (`--` included), when the
/// command parses it under that name or as an alias.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn parsed_cli_option(name: &str) -> Option<&'static str> {
    let name = name.strip_prefix("--")?;
    cli_args::OPTION_SPECS
        .iter()
        .find(|spec| spec.canonical == name || spec.aliases.contains(&name))
        .map(|spec| spec.canonical)
}

#[test]
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn native_cli_claims_match_process_and_upstream_runner_tests() {
    // Commands are complete dispatch entries; individual options remain explicit
    // when their format or policy mapping has not been implemented yet.
    let ledger = ledger();
    assert_cli_commands_match(&ledger);
    assert_cli_exit_statuses_match(&ledger);
    let behavior_compatible = BTreeSet::from([
        "add-id-attr",
        "binary-data",
        "enable-asn1-signatures-hack",
        "enable-visa3d-hack",
        "enabled-key-data",
        "enabled-reference-uris",
        "help",
        "id-attr",
        "ignore-manifests",
        "insecure",
        "lax-key-search",
        "node-id",
        "node-name",
        "output",
        "print-debug",
        "print-xml-debug",
        "pwd",
        "relationship-legacy",
        "rsa-pkcs1-allow-absent-digest-params",
        "url-map",
        "verbose",
        "verify-crls",
        "xml-data",
    ]);
    let provider_limited = BTreeSet::from([
        "X509-skip-strict-checks",
        "aes-key",
        "crypto",
        "crypto-config",
        "gen-key",
        "hmac-key",
        "keys-file",
        "pkcs12",
        "pkcs8-der",
        "pkcs8-pem",
        "print-crypto-library-errors",
        "privkey-der",
        "privkey-pem",
        "pubkey-cert-der",
        "pubkey-cert-pem",
        "pubkey-der",
        "pubkey-pem",
        "session-key",
        "trusted-der",
        "trusted-pem",
        "untrusted-der",
        "untrusted-pem",
    ]);
    let runtime_options: BTreeSet<_> = cli_args::OPTION_SPECS
        .iter()
        .map(|spec| spec.canonical)
        .collect();
    // Native extensions are intentionally absent from the donor inventory.
    // Keep the list explicit so adding an option cannot silently weaken the
    // libxmlsec1 compatibility classification below.
    let native_extension_options = BTreeSet::from(["xml-backend", "utc-facts"]);
    assert!(native_extension_options.is_subset(&runtime_options));
    assert!(native_extension_options.iter().all(|option| {
        !ledger
            .items
            .iter()
            .any(|item| item.kind == "cli-option" && item.name == format!("--{option}"))
    }));
    // Every option the command parses is a donor option or a listed
    // extension, and every listed option is parsed.
    let offered = offered_cli_options();
    assert!(offered.is_subset(&runtime_options));
    for spec in cli_args::OPTION_SPECS {
        assert!(
            native_extension_options.contains(spec.canonical)
                || ledger.items.iter().any(|item| item.kind == "cli-option"
                    && item.name == format!("--{}", spec.canonical)),
            "--{} is parsed but not inventoried",
            spec.canonical
        );
    }
    assert_cli_option_outcomes(&ledger, &offered, &behavior_compatible, &provider_limited);
}

/// A donor option is classified as offered exactly when a command accepts
/// it: a planned or unsupported option no command accepts, and an option a
/// command accepts has a behavior outcome, the one its class states.
#[cfg(all(feature = "xmldsig", feature = "xmlenc", feature = "c14n"))]
fn assert_cli_option_outcomes(
    ledger: &Ledger,
    offered: &BTreeSet<&str>,
    behavior_compatible: &BTreeSet<&str>,
    provider_limited: &BTreeSet<&str>,
) {
    let resource_limits = BTreeSet::from([
        "max-key-info-children",
        "max-references",
        "max-transforms",
        "max-x509-data-children",
        "xpath-ops-limit",
        "uri-read-bytes-limit",
    ]);
    for item in ledger.items.iter().filter(|item| item.kind == "cli-option") {
        let outcome = classification(ledger, item).outcome.as_str();
        let canonical = parsed_cli_option(&item.name);
        let accepted = canonical.is_some_and(|name| offered.contains(name));
        let expected = match canonical {
            // The build feature decides whether the option exists; its class
            // states the feature.
            None if item.name == "--des-key" => {
                assert_eq!(outcome, "compatibility-profile-only");
                continue;
            }
            _ if !accepted => {
                assert!(
                    matches!(outcome, "planned" | "intentionally-unsupported"),
                    "{} is accepted by no command but classified {outcome}",
                    item.name
                );
                continue;
            }
            Some("des-key") => "compatibility-profile-only",
            Some(name) if behavior_compatible.contains(name) => "behavior-compatible",
            Some(name) if provider_limited.contains(name) => "provider-limited",
            Some(name) if resource_limits.contains(name) => "compatibility-profile-only",
            Some(name) => panic!("--{name} is accepted but has no expected outcome"),
            None => unreachable!(),
        };
        assert_eq!(
            outcome, expected,
            "CLI option {} has the wrong compatibility classification",
            item.name
        );
    }
}

#[test]
fn deprecated_surface_is_explicitly_classified() {
    // Deprecated generic functions are declared like the rest of the generic
    // surface, which claims no C tier, except those the library offers in no
    // form, as it reads no file; deprecated backend functions share the
    // backend's classification.
    let ledger = ledger();
    let headers = compatible_headers();
    let deprecated: Vec<_> = ledger
        .items
        .iter()
        .filter(|item| item.kind == "deprecated-api")
        .collect();
    assert_eq!(deprecated.len(), 28);
    for item in deprecated {
        if from_backend_header(item) {
            assert_eq!(item.classification, "backend-specific-surface");
            assert_eq!(
                classification(&ledger, item).outcome,
                "intentionally-unsupported"
            );
        } else if item.classification == "not-offered-c-surface" {
            assert_eq!(
                classification(&ledger, item).outcome,
                "intentionally-unsupported"
            );
            assert!(
                !headers.iter().any(|(_, text)| declares(text, &item.name)),
                "{} is declared",
                item.name
            );
        } else {
            assert_eq!(item.classification, "deprecated-generic-surface");
            assert_eq!(
                classification(&ledger, item).outcome,
                "binary-abi-incompatible"
            );
            assert!(
                headers.iter().any(|(_, text)| declares(text, &item.name)),
                "{} is not declared",
                item.name
            );
        }
    }
}
#[cfg(all(feature = "xmldsig", feature = "xmlenc"))]
use xml_sec as roxmltree;
