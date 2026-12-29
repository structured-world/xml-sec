use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

mod abi;
mod builds;

use builds::{Build, Versions};

#[derive(Debug, Deserialize)]
struct RulesFile {
    schema_version: u32,
    evidence: BTreeMap<String, Evidence>,
    rules: Vec<Rule>,
    /// What the library does about each item one build declares differently.
    #[serde(default)]
    divergences: Vec<DivergenceRule>,
}

/// A reviewed divergence between the builds: which items of one build it
/// covers and whether the library offers that build's form of them.
#[derive(Debug, Deserialize)]
struct DivergenceRule {
    id: String,
    only_in: Build,
    kinds: Vec<String>,
    #[serde(default)]
    name_regex: Option<String>,
    /// The values the rule was reviewed for: a divergence of a string's value
    /// names both the string and the value, so a new value of a reviewed
    /// string needs a new review.
    #[serde(default)]
    detail_regex: Option<String>,
    #[serde(default)]
    source_regex: Option<String>,
    /// Whether the library offers the form this build declares.
    followed: bool,
    rationale: String,
}

/// A divergence as the ledger records it.
#[derive(Debug, Serialize)]
struct Divergence {
    only_in: Build,
    followed: bool,
    rationale: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Evidence {
    test: String,
    description: String,
}

#[derive(Debug, Deserialize)]
struct Rule {
    id: String,
    kinds: Vec<String>,
    #[serde(default)]
    name_regex: Option<String>,
    #[serde(default)]
    source_regex: Option<String>,
    /// Matches only items of one build whose divergence has this `followed`:
    /// `false` selects the forms of one build the library does not take.
    #[serde(default)]
    followed: Option<bool>,
    outcome: Outcome,
    rationale: String,
    evidence: String,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Outcome {
    Exact,
    SourceCompatible,
    BehaviorCompatible,
    CompatibilityProfileOnly,
    ProviderLimited,
    IntentionallyUnsupported,
    BinaryAbiIncompatible,
    Planned,
}

#[derive(Debug, Serialize)]
struct Ledger {
    schema_version: u32,
    upstream: Upstream,
    generated_by: String,
    evidence: BTreeMap<String, Evidence>,
    classifications: BTreeMap<String, Classification>,
    divergences: BTreeMap<String, Divergence>,
    items: Vec<LedgerItem>,
}

/// The upstream a ledger describes: the version each build's `configure.ac`
/// declares. Commits are printed by the run, not stored, so an upstream
/// commit that changes nothing the ledger records leaves it as it is.
#[derive(Debug, Serialize)]
struct Upstream {
    project: String,
    repository: String,
    #[serde(flatten)]
    versions: Versions,
}

impl Upstream {
    fn libxmlsec1(versions: Versions) -> Self {
        Self {
            project: "libxmlsec1".into(),
            repository: "https://github.com/lsh123/xmlsec".into(),
            versions,
        }
    }
}

#[derive(Debug, Clone)]
struct SurfaceItem {
    kind: String,
    name: String,
    source: String,
    /// Where the donor declares the item, for diagnostics only: the ledger
    /// records what is declared, so a declaration moved by an unrelated
    /// upstream edit leaves it unchanged.
    line: usize,
    detail: String,
    exit_code: Option<i32>,
    conditions: Vec<String>,
    /// The one build declaring the item; `None` when both declare it alike.
    only_in: Option<Build>,
}

#[derive(Debug, Serialize)]
struct LedgerItem {
    kind: String,
    name: String,
    source: String,
    detail: String,
    /// The complete active preprocessor directive history; absent for an
    /// unconditional item.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    conditions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    /// The one build declaring the item; absent when both declare it alike.
    #[serde(skip_serializing_if = "Option::is_none")]
    only_in: Option<Build>,
    classification: String,
    /// The divergence rule covering an item of one build.
    #[serde(skip_serializing_if = "Option::is_none")]
    divergence: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct Classification {
    outcome: Outcome,
    rationale: String,
    evidence: String,
}

#[derive(Debug, Deserialize)]
struct BehaviorRulesFile {
    schema_version: u32,
    evidence: BTreeMap<String, BehaviorEvidence>,
    behaviors: Vec<BehaviorRule>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct BehaviorEvidence {
    /// Assertions proving accepted/successful behavior. A differential test may
    /// also appear in `negative` when it proves both outcomes in one execution.
    positive: Vec<BehaviorTest>,
    /// Assertions proving rejected/failing behavior, not necessarily separate
    /// test executables from the paired positive assertions.
    negative: Vec<BehaviorTest>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct BehaviorTest {
    file: String,
    test: String,
    description: String,
}

#[derive(Debug, Deserialize)]
struct BehaviorRule {
    id: String,
    category: String,
    summary: String,
    classification: BehaviorClassification,
    control: BehaviorControl,
    evidence: String,
    donor_anchors: Vec<DonorAnchorRule>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum BehaviorClassification {
    Native,
    CompatibilityPolicy,
    PlannedCCompatibilityBoundary,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct BehaviorControl {
    boundary: String,
    setting: String,
    default: String,
}

#[derive(Debug, Deserialize)]
struct DonorAnchorRule {
    source: String,
    needle: String,
}

#[derive(Debug, Serialize)]
struct BehaviorLedger {
    schema_version: u32,
    upstream: Upstream,
    generated_by: String,
    evidence: BTreeMap<String, BehaviorEvidence>,
    behaviors: Vec<BehaviorLedgerItem>,
}

#[derive(Debug, Serialize)]
struct BehaviorLedgerItem {
    id: String,
    category: String,
    summary: String,
    classification: BehaviorClassification,
    control: BehaviorControl,
    evidence: String,
    donor_anchors: Vec<DonorAnchor>,
}

/// A donor statement a behavior rests on, named by its unique text.
#[derive(Debug, Serialize)]
struct DonorAnchor {
    source: String,
    needle: String,
    /// The one build stating it; absent when both do.
    #[serde(skip_serializing_if = "Option::is_none")]
    only_in: Option<Build>,
}

/// One build's donor checkout, read from a detached snapshot of its `HEAD`.
struct Side {
    build: Build,
    version: String,
    snapshot: tempfile::TempDir,
}

impl Side {
    fn read(build: Build, donor: &Path) -> Result<Self, String> {
        let commit = donor_head(donor)?;
        let snapshot = snapshot_donor(donor, &commit)?;
        let version = donor_version(snapshot.path())?;
        eprintln!(
            "libxmlsec1 {version} ({}) at upstream {commit}",
            build.name()
        );
        Ok(Self {
            build,
            version,
            snapshot,
        })
    }

    fn path(&self) -> &Path {
        self.snapshot.path()
    }
}

/// What a command reads: both builds' donors to generate, or one build's to
/// check, the other build being taken from the committed artifact.
enum Donors {
    Both(Side, Side),
    One(Side),
}

fn main() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or_else(usage)?;
    if let Some(abi) = command.strip_prefix("abi-") {
        return match abi {
            "generate" => abi::run(false, args),
            "check" => abi::run(true, args),
            _ => Err(usage()),
        };
    }
    let check = match command.as_str() {
        "generate" | "behavior-generate" => false,
        "check" | "behavior-check" => true,
        _ => return Err(usage()),
    };
    let [first, second, rules_path, output]: [String; 4] =
        args.collect::<Vec<_>>().try_into().map_err(|_| usage())?;
    let (rules_path, output) = (PathBuf::from(rules_path), PathBuf::from(output));
    let donors = if check {
        Donors::One(Side::read(Build::parse(&first)?, Path::new(&second))?)
    } else {
        Donors::Both(
            Side::read(Build::Release, Path::new(&first))?,
            Side::read(Build::Master, Path::new(&second))?,
        )
    };
    let bytes = if command.starts_with("behavior-") {
        behavior_ledger(&donors, &rules_path, &output)?
    } else {
        declaration_ledger(&donors, &rules_path, &output)?
    };
    write_or_check(check, &output, &bytes)
}

/// Writes a generated artifact, or with `check` compares it with the
/// committed one.
fn write_or_check(check: bool, output: &Path, bytes: &[u8]) -> Result<(), String> {
    if check {
        let existing = fs::read(output)
            .map_err(|error| format!("read generated ledger {}: {error}", output.display()))?;
        if existing != bytes {
            return Err(format!(
                "{} is stale; regenerate it from both builds with the capability-ledger tool",
                output.display()
            ));
        }
        return Ok(());
    }
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("create {}: {error}", parent.display()))?;
    }
    fs::write(output, bytes).map_err(|error| format!("write {}: {error}", output.display()))
}

fn usage() -> String {
    "usage: xml-sec-capability-ledger <generate|behavior-generate> <release-donor> <master-donor> <rules.json> <ledger.json>\n       xml-sec-capability-ledger <check|behavior-check> <release|master> <donor> <rules.json> <ledger.json>\n       xml-sec-capability-ledger <abi-generate|abi-check> <ledger.json> <ownership-rules.json> <xmlsec1-prefix> <snapshot.json>".into()
}

/// The committed artifact at `output`, as JSON.
fn committed(output: &Path) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    let bytes = fs::read(output)
        .map_err(|error| format!("read committed {}: {error}", output.display()))?;
    match serde_json::from_slice(&bytes)
        .map_err(|error| format!("parse committed {}: {error}", output.display()))?
    {
        serde_json::Value::Object(object) => Ok(object),
        _ => Err(format!("{} is not a JSON object", output.display())),
    }
}

/// The version `build` declares in a committed artifact.
fn committed_version(
    artifact: &serde_json::Map<String, serde_json::Value>,
    build: Build,
) -> Result<String, String> {
    builds::field(artifact, "upstream")?
        .get(build.name())
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("the committed artifact names no {} version", build.name()))
}

/// The items `build` declares, read back from a committed ledger.
fn committed_surface(
    artifact: &serde_json::Map<String, serde_json::Value>,
    build: Build,
) -> Result<Vec<SurfaceItem>, String> {
    let items = builds::field(artifact, "items")?
        .as_array()
        .ok_or("the committed ledger's items are not a list")?;
    builds::side(items, build)?
        .into_iter()
        .map(|item| {
            let text = |name: &str| {
                item.get(name)
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| format!("a committed item has no {name}: {item}"))
            };
            let conditions = match item.get("conditions") {
                None => Vec::new(),
                Some(value) => serde_json::from_value(value.clone())
                    .map_err(|error| format!("committed conditions: {error}"))?,
            };
            let exit_code = match item.get("exit_code") {
                None => None,
                Some(value) => Some(
                    value
                        .as_i64()
                        .and_then(|code| i32::try_from(code).ok())
                        .ok_or_else(|| format!("committed exit code: {value}"))?,
                ),
            };
            Ok(SurfaceItem {
                kind: text("kind")?,
                name: text("name")?,
                source: text("source")?,
                line: 0,
                detail: text("detail")?,
                exit_code,
                conditions,
                only_in: None,
            })
        })
        .collect()
}

/// The declaration ledger of both builds.
fn declaration_ledger(
    donors: &Donors,
    rules_path: &Path,
    output: &Path,
) -> Result<Vec<u8>, String> {
    let rules: RulesFile = serde_json::from_slice(
        &fs::read(rules_path).map_err(|error| format!("read {}: {error}", rules_path.display()))?,
    )
    .map_err(|error| format!("parse {}: {error}", rules_path.display()))?;
    if rules.schema_version != 1 {
        return Err(format!("unsupported rules schema {}", rules.schema_version));
    }
    let (versions, release, master) = match donors {
        Donors::Both(release, master) => (
            Versions {
                release: release.version.clone(),
                master: master.version.clone(),
            },
            extract_surface(release.path())?,
            extract_surface(master.path())?,
        ),
        Donors::One(side) => {
            let artifact = committed(output)?;
            let other = side.build.other();
            let theirs = committed_surface(&artifact, other)?;
            let versions = Versions::from_sides(
                side.build,
                side.version.clone(),
                committed_version(&artifact, other)?,
            );
            let own = extract_surface(side.path())?;
            match side.build {
                Build::Release => (versions, own, theirs),
                Build::Master => (versions, theirs, own),
            }
        }
    };
    let surface = merge_surface(release, master);
    let ledger = classify(surface, rules, Upstream::libxmlsec1(versions))?;
    let mut bytes = serde_json::to_vec_pretty(&ledger).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Both builds' surfaces as one: an item both declare alike once, an item of
/// one build marked with it, in identity order.
fn merge_surface(release: Vec<SurfaceItem>, master: Vec<SurfaceItem>) -> Vec<SurfaceItem> {
    let key = |entry: &SurfaceItem| {
        let (kind, name, source, detail, conditions) = identity(entry);
        (
            kind.to_owned(),
            name.to_owned(),
            source.to_owned(),
            detail.to_owned(),
            conditions.to_vec(),
            entry.exit_code,
        )
    };
    let theirs: BTreeSet<_> = master.iter().map(key).collect();
    let ours: BTreeSet<_> = release.iter().map(key).collect();
    let mut merged: Vec<SurfaceItem> = release
        .into_iter()
        .map(|mut entry| {
            if !theirs.contains(&key(&entry)) {
                entry.only_in = Some(Build::Release);
            }
            entry
        })
        .collect();
    merged.extend(
        master
            .into_iter()
            .filter(|entry| !ours.contains(&key(entry)))
            .map(|mut entry| {
                entry.only_in = Some(Build::Master);
                entry
            }),
    );
    merged.sort_by(|left, right| {
        identity(left)
            .cmp(&identity(right))
            .then(left.exit_code.cmp(&right.exit_code))
            .then(left.only_in.cmp(&right.only_in))
    });
    merged
}

/// Whether each anchor of `rules` is stated exactly once in `donor`: true
/// for one statement, false for none; more than one is ambiguous.
fn anchor_presence(
    donor: &Path,
    rules: &[BehaviorRule],
) -> Result<BTreeSet<(String, String)>, String> {
    let mut present = BTreeSet::new();
    for anchor in rules.iter().flat_map(|rule| &rule.donor_anchors) {
        if resolve_donor_anchor(donor, anchor)? {
            present.insert((anchor.source.clone(), anchor.needle.clone()));
        }
    }
    Ok(present)
}

/// The anchors `build` states, read back from a committed behavior ledger.
fn committed_anchors(
    artifact: &serde_json::Map<String, serde_json::Value>,
    build: Build,
) -> Result<BTreeSet<(String, String)>, String> {
    let behaviors = builds::field(artifact, "behaviors")?
        .as_array()
        .ok_or("the committed behaviors are not a list")?;
    let mut present = BTreeSet::new();
    for behavior in behaviors {
        let anchors = behavior
            .get("donor_anchors")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| format!("a committed behavior has no anchors: {behavior}"))?;
        for anchor in builds::side(anchors, build)? {
            let text = |name: &str| {
                anchor
                    .get(name)
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| format!("a committed anchor has no {name}: {anchor}"))
            };
            present.insert((text("source")?, text("needle")?));
        }
    }
    Ok(present)
}

/// The anchors each build states, with the builds' versions: both read from
/// their checkouts, or one read and the other taken from the committed
/// ledger at `output`.
fn anchors_of_builds(
    donors: &Donors,
    rules: &[BehaviorRule],
    output: &Path,
) -> Result<(Versions, AnchorSet, AnchorSet), String> {
    Ok(match donors {
        Donors::Both(release, master) => (
            Versions {
                release: release.version.clone(),
                master: master.version.clone(),
            },
            anchor_presence(release.path(), rules)?,
            anchor_presence(master.path(), rules)?,
        ),
        Donors::One(side) => {
            let artifact = committed(output)?;
            let other = side.build.other();
            let theirs = committed_anchors(&artifact, other)?;
            let versions = Versions::from_sides(
                side.build,
                side.version.clone(),
                committed_version(&artifact, other)?,
            );
            let own = anchor_presence(side.path(), rules)?;
            match side.build {
                Build::Release => (versions, own, theirs),
                Build::Master => (versions, theirs, own),
            }
        }
    })
}

/// The `(source, needle)` anchors one build states.
type AnchorSet = BTreeSet<(String, String)>;

/// `anchor` with the build that alone states it, if one does.
fn place_anchor(
    anchor: DonorAnchorRule,
    release: &AnchorSet,
    master: &AnchorSet,
) -> Result<DonorAnchor, String> {
    let key = (anchor.source.clone(), anchor.needle.clone());
    let only_in = match (release.contains(&key), master.contains(&key)) {
        (true, true) => None,
        (true, false) => Some(Build::Release),
        (false, true) => Some(Build::Master),
        (false, false) => {
            return Err(format!(
                "donor anchor {:?} in {} is stated by neither build",
                anchor.needle, anchor.source
            ));
        }
    };
    Ok(DonorAnchor {
        source: anchor.source,
        needle: anchor.needle,
        only_in,
    })
}

fn behavior_ledger(donors: &Donors, rules_path: &Path, output: &Path) -> Result<Vec<u8>, String> {
    let rules: BehaviorRulesFile = serde_json::from_slice(
        &fs::read(rules_path).map_err(|error| format!("read {}: {error}", rules_path.display()))?,
    )
    .map_err(|error| format!("parse {}: {error}", rules_path.display()))?;
    if rules.schema_version != 1 {
        return Err(format!(
            "unsupported behavior rules schema {}",
            rules.schema_version
        ));
    }
    validate_behavior_categories(&rules.behaviors)?;
    validate_behavior_evidence(&rules.evidence)?;
    let referenced_evidence = rules
        .behaviors
        .iter()
        .map(|behavior| behavior.evidence.clone())
        .collect::<BTreeSet<_>>();
    validate_behavior_evidence_references(&rules.evidence, &referenced_evidence)?;

    let (versions, release, master) = anchors_of_builds(donors, &rules.behaviors, output)?;

    let mut ids = BTreeSet::new();
    let mut behaviors = Vec::with_capacity(rules.behaviors.len());
    for rule in rules.behaviors {
        if !ids.insert(rule.id.clone()) {
            return Err(format!("duplicate behavior id {}", rule.id));
        }
        if !rules.evidence.contains_key(&rule.evidence) {
            return Err(format!(
                "behavior {} references missing evidence {}",
                rule.id, rule.evidence
            ));
        }
        if rule.control.boundary.trim().is_empty()
            || rule.control.setting.trim().is_empty()
            || rule.control.default.trim().is_empty()
        {
            return Err(format!(
                "behavior {} has an incomplete control boundary",
                rule.id
            ));
        }
        if rule.donor_anchors.is_empty() {
            return Err(format!("behavior {} has no donor anchors", rule.id));
        }
        let donor_anchors = rule
            .donor_anchors
            .into_iter()
            .map(|anchor| place_anchor(anchor, &release, &master))
            .collect::<Result<Vec<_>, String>>()?;
        behaviors.push(BehaviorLedgerItem {
            id: rule.id,
            category: rule.category,
            summary: rule.summary,
            classification: rule.classification,
            control: rule.control,
            evidence: rule.evidence,
            donor_anchors,
        });
    }
    behaviors.sort_by(|left, right| left.id.cmp(&right.id));
    let ledger = BehaviorLedger {
        schema_version: 2,
        upstream: Upstream::libxmlsec1(versions),
        generated_by: "xml-sec-capability-ledger behavior-generate".into(),
        evidence: rules.evidence,
        behaviors,
    };
    let mut bytes = serde_json::to_vec_pretty(&ledger).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn validate_behavior_categories(behaviors: &[BehaviorRule]) -> Result<(), String> {
    let actual = behaviors
        .iter()
        .map(|behavior| behavior.category.as_str())
        .collect::<BTreeSet<_>>();
    let required = [
        "callback-ordering",
        "context-after-failure",
        "dom-mutation",
        "dtd-xml-id-caller-id",
        "empty-uri-xpointer",
        "error-invalid-classification",
        "here-semantics",
        "implicit-c14n-adapters",
        "manifest-status",
        "multiple-signatures",
        "signature-value-encoding",
        "visa3d-ids",
    ];
    for category in required {
        if !actual.contains(category) {
            return Err(format!("behavior ledger is missing category {category}"));
        }
    }
    Ok(())
}

fn validate_behavior_evidence(evidence: &BTreeMap<String, BehaviorEvidence>) -> Result<(), String> {
    for (id, evidence) in evidence {
        if evidence.positive.is_empty() || evidence.negative.is_empty() {
            return Err(format!(
                "evidence {id} must have positive and negative tests"
            ));
        }
        validate_unique_behavior_assertions(id, "positive", &evidence.positive)?;
        validate_unique_behavior_assertions(id, "negative", &evidence.negative)?;
        for negative in &evidence.negative {
            if evidence.positive.iter().any(|positive| {
                behavior_assertion_key(positive) == behavior_assertion_key(negative)
            }) {
                return Err(format!(
                    "evidence {id} repeats an identical positive and negative assertion for {}",
                    negative.test
                ));
            }
        }
        for test in evidence.positive.iter().chain(&evidence.negative) {
            let path = Path::new(&test.file);
            if path.is_absolute() || test.file.contains("..") {
                return Err(format!("evidence {id} has unsafe test path {}", test.file));
            }
            let source = fs::read_to_string(path)
                .map_err(|error| format!("read evidence test {}: {error}", path.display()))?;
            if !contains_test_declaration(&source, &test.test)? {
                return Err(format!(
                    "evidence {id} test {} is absent from {}",
                    test.test, test.file
                ));
            }
        }
    }
    Ok(())
}

fn validate_unique_behavior_assertions(
    evidence_id: &str,
    polarity: &str,
    assertions: &[BehaviorTest],
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for assertion in assertions {
        if !seen.insert(behavior_assertion_key(assertion)) {
            return Err(format!(
                "evidence {evidence_id} has a duplicate {polarity} assertion for {}",
                assertion.test
            ));
        }
    }
    Ok(())
}

fn behavior_assertion_key(assertion: &BehaviorTest) -> (&str, &str, &str) {
    (&assertion.file, &assertion.test, &assertion.description)
}

fn validate_behavior_evidence_references(
    evidence: &BTreeMap<String, BehaviorEvidence>,
    referenced: &BTreeSet<String>,
) -> Result<(), String> {
    for id in evidence.keys() {
        if !referenced.contains(id) {
            return Err(format!("evidence {id} is referenced by no behavior"));
        }
    }
    Ok(())
}

fn contains_test_declaration(source: &str, test_name: &str) -> Result<bool, String> {
    let file =
        syn::parse_file(source).map_err(|error| format!("parse Rust evidence source: {error}"))?;
    Ok(attributes_allow_behavior_evidence(&file.attrs)
        && enabled_test_declaration_count(&file.items, test_name) == 1)
}

fn enabled_test_declaration_count(items: &[syn::Item], test_name: &str) -> usize {
    items
        .iter()
        .map(|item| match item {
            syn::Item::Fn(function) => usize::from(is_enabled_test(function, test_name)),
            syn::Item::Mod(module) if attributes_allow_behavior_evidence(&module.attrs) => {
                module.content.as_ref().map_or(0, |(_, nested)| {
                    enabled_test_declaration_count(nested, test_name)
                })
            }
            _ => 0,
        })
        .sum()
}

fn is_enabled_test(function: &syn::ItemFn, test_name: &str) -> bool {
    function.sig.ident == test_name
        && function
            .attrs
            .iter()
            .any(|attribute| attribute.path().is_ident("test"))
        // Ledger evidence must execute in every supported build, not merely
        // exist behind a target/feature condition or ignore.
        && !function.attrs.iter().any(|attribute| {
            ["ignore", "should_panic", "cfg", "cfg_attr"]
                .iter()
                .any(|name| attribute.path().is_ident(name))
        })
}

fn attributes_allow_behavior_evidence(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().all(|attribute| {
        if attribute.path().is_ident("cfg") {
            // Unit tests conventionally live in a cfg(test) module. Any other
            // module condition means the evidence is absent from some builds.
            return attribute
                .parse_args::<syn::Ident>()
                .is_ok_and(|condition| condition == "test");
        }
        !attribute.path().is_ident("cfg_attr") && !attribute.path().is_ident("ignore")
    })
}

/// Whether `donor` states `anchor`: exactly once is true, a missing source
/// file or text is false, more than once is ambiguous and fails.
fn resolve_donor_anchor(donor: &Path, anchor: &DonorAnchorRule) -> Result<bool, String> {
    let source_path = Path::new(&anchor.source);
    if source_path.is_absolute() || anchor.source.contains("..") {
        return Err(format!("unsafe donor source {}", anchor.source));
    }
    let path = donor.join(source_path);
    let source = match fs::read_to_string(&path) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("read donor source {}: {error}", anchor.source)),
    };
    match source.matches(&anchor.needle).count() {
        0 => Ok(false),
        1 => Ok(true),
        count => Err(format!(
            "donor anchor {:?} in {} matched {count} times; expected exactly one",
            anchor.needle, anchor.source
        )),
    }
}

/// The commit checked out in `donor`, the source the ledger is generated from.
fn donor_head(donor: &Path) -> Result<String, String> {
    let output = Command::new("git")
        .args([
            "-C",
            donor.to_str().ok_or("donor path is not UTF-8")?,
            "rev-parse",
            "HEAD",
        ])
        .output()
        .map_err(|error| format!("run git for donor identity: {error}"))?;
    if !output.status.success() {
        return Err("donor is not a readable Git checkout".into());
    }
    let commit = String::from_utf8(output.stdout)
        .map_err(|_| "git donor identity is not UTF-8")?
        .trim()
        .to_owned();
    if commit.len() != 40 || !commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("donor HEAD is not a commit: {commit:?}"));
    }
    Ok(commit)
}

/// The version the donor's `configure.ac` declares: the second bracketed
/// argument of xmlsec1's `AC_INIT`.
fn donor_version(donor: &Path) -> Result<String, String> {
    let configure = fs::read_to_string(donor.join("configure.ac"))
        .map_err(|error| format!("read donor configure.ac: {error}"))?;
    configured_version(&configure)
        .ok_or_else(|| "donor configure.ac declares no xmlsec1 version".into())
}

fn configured_version(configure: &str) -> Option<String> {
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

fn snapshot_donor(donor: &Path, commit: &str) -> Result<tempfile::TempDir, String> {
    let snapshot =
        tempfile::tempdir().map_err(|error| format!("create donor snapshot: {error}"))?;
    let output = donor_clone_command(donor, snapshot.path())
        .output()
        .map_err(|error| format!("clone donor snapshot: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "clone donor snapshot: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let output = Command::new("git")
        .args(["-C"])
        .arg(snapshot.path())
        .args(["checkout", "--quiet", "--detach", commit])
        .output()
        .map_err(|error| format!("checkout donor snapshot: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "checkout donor snapshot: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(snapshot)
}

fn donor_clone_command(donor: &Path, snapshot: &Path) -> Command {
    let mut command = Command::new("git");
    command
        .args(["clone", "--quiet", "--no-checkout", "--"])
        .arg(donor)
        .arg(snapshot);
    command
}

fn extract_surface(donor: &Path) -> Result<Vec<SurfaceItem>, String> {
    let headers = installed_headers(donor)?;
    let mut items = Vec::new();
    for header in &headers {
        items.push(item("header", header, header, 1, "installed public header"));
        extract_header(donor, header, &mut items)?;
    }
    extract_internal_exports(donor, &mut items)?;
    extract_build_defines(donor, &mut items)?;
    extract_algorithm_uris(donor, &mut items)?;
    extract_cli(donor, &mut items)?;
    extract_test_families(donor, &mut items)?;

    items = deduplicate_surface(items);
    items.sort_by(|left, right| identity(left).cmp(&identity(right)));
    Ok(items)
}

/// What tells two surface items apart: the declaration and the branch it is
/// in, never its position in the donor file.
fn identity(entry: &SurfaceItem) -> (&str, &str, &str, &str, &[String]) {
    (
        &entry.kind,
        &entry.name,
        &entry.source,
        &entry.detail,
        &entry.conditions,
    )
}

fn deduplicate_surface(mut items: Vec<SurfaceItem>) -> Vec<SurfaceItem> {
    let mut seen = BTreeSet::new();
    items.retain(|entry| {
        let (kind, name, source, detail, conditions) = identity(entry);
        seen.insert((
            kind.to_owned(),
            name.to_owned(),
            source.to_owned(),
            detail.to_owned(),
            conditions.to_vec(),
        ))
    });
    items
}

fn installed_headers(donor: &Path) -> Result<Vec<String>, String> {
    let root = donor.join("include/xmlsec");
    let mut makefiles = vec![root.join("Makefile.am")];
    for entry in fs::read_dir(&root).map_err(|error| format!("read {}: {error}", root.display()))? {
        let path = entry
            .map_err(|error| error.to_string())?
            .path()
            .join("Makefile.am");
        if path.is_file() && !path.starts_with(donor.join(PRIVATE_HEADERS)) {
            makefiles.push(path);
        }
    }
    makefiles.sort();

    let mut result = BTreeSet::new();
    for makefile in makefiles {
        let content = fs::read_to_string(&makefile)
            .map_err(|error| format!("read {}: {error}", makefile.display()))?;
        let relative_dir = makefile
            .parent()
            .and_then(|path| path.strip_prefix(&root).ok())
            .unwrap_or(Path::new(""));
        collect_installed_headers(&content, relative_dir, &mut result);
    }
    if result.len() < 50 {
        return Err(format!(
            "only {} installed headers discovered",
            result.len()
        ));
    }
    Ok(result.into_iter().collect())
}

fn collect_installed_headers(content: &str, relative_dir: &Path, result: &mut BTreeSet<String>) {
    let assignment = Regex::new(r"^[A-Za-z0-9_]*inc_HEADERS\s*=")
        .expect("valid installed header assignment regex");
    let header = Regex::new(r"([A-Za-z0-9_./-]+\.h)\s*\\?").expect("valid header regex");
    let mut in_headers = false;
    for line in content.lines() {
        if assignment.is_match(line) {
            in_headers = true;
        }
        if !in_headers {
            continue;
        }
        for capture in header.captures_iter(line) {
            result.insert(
                Path::new("include/xmlsec")
                    .join(relative_dir)
                    .join(&capture[1])
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
        if line.contains("$(NULL)") || !line.trim_end().ends_with('\\') {
            in_headers = false;
        }
    }
}

/// Declaration patterns shared by every scanned header, compiled once.
struct HeaderPatterns {
    macro_name: Regex,
    callback: Regex,
    enum_name: Regex,
    struct_name: Regex,
}

static HEADER_PATTERNS: std::sync::LazyLock<HeaderPatterns> =
    std::sync::LazyLock::new(|| HeaderPatterns {
        macro_name: Regex::new(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)")
            .expect("valid macro regex"),
        callback: Regex::new(r"\(\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
            .expect("valid callback regex"),
        enum_name: Regex::new(r"}\s*([A-Za-z_][A-Za-z0-9_]*)\s*;").expect("valid enum regex"),
        struct_name: Regex::new(r"^\s*struct\s+(_xmlSec[A-Za-z0-9_]*)")
            .expect("valid struct regex"),
    });

/// The installed header text and its reported source, rendering a
/// configure template when the donor ships one.
fn header_source(donor: &Path, source: &str) -> Result<(String, String), String> {
    let source_path = donor.join(source);
    let template_path = donor.join(format!("{source}.in"));
    if template_path.is_file() {
        let extraction_source = format!("{source}.in");
        let template = fs::read_to_string(&template_path)
            .map_err(|error| format!("read {extraction_source}: {error}"))?;
        let configure = fs::read_to_string(donor.join("configure.ac"))
            .map_err(|error| format!("read donor configure.ac: {error}"))?;
        let content = render_configured_header(&template, &configure)
            .map_err(|error| format!("configure {extraction_source}: {error}"))?;
        Ok((extraction_source, content))
    } else if source_path.is_file() {
        let content =
            fs::read_to_string(&source_path).map_err(|error| format!("read {source}: {error}"))?;
        Ok((source.to_owned(), content))
    } else {
        Err(format!(
            "installed header {source} has no source or configure template"
        ))
    }
}

/// Record one exported declaration with its registry and deprecation facets.
fn extract_export(
    block: &str,
    source: &str,
    extraction_source: &str,
    line_number: usize,
    items: &mut Vec<SurfaceItem>,
) -> Result<(), String> {
    let detail = normalize_c(block).map_err(|error| {
        format!("normalize export at {extraction_source}:{line_number}: {error}")
    })?;
    let name = exported_name(block).ok_or_else(|| {
        format!("cannot extract exported symbol at {extraction_source}:{line_number}: {detail}")
    })?;
    // `name (` and `name(` declare the same function.
    let detail = detail.replacen(&format!("{name} ("), &format!("{name}("), 1);
    let backend = source.split('/').count() > 3;
    let kind = if backend {
        "backend-api"
    } else if block.contains("_EXPORT_VAR") {
        "export-variable"
    } else {
        "export-function"
    };
    items.push(item(kind, &name, extraction_source, line_number, &detail));
    if is_registry_api(&name) {
        items.push(item(
            "registry",
            &name,
            extraction_source,
            line_number,
            &detail,
        ));
    }
    if block.contains("XMLSEC_DEPRECATED") {
        items.push(item(
            "deprecated-api",
            &name,
            extraction_source,
            line_number,
            &detail,
        ));
    }
    Ok(())
}

/// Record every alias a typedef declares; a typedef without one is malformed.
fn extract_typedef(
    block: &str,
    extraction_source: &str,
    line_number: usize,
    items: &mut Vec<SurfaceItem>,
) -> Result<(), String> {
    let detail = normalize_c(block).map_err(|error| {
        format!("normalize typedef at {extraction_source}:{line_number}: {error}")
    })?;
    let aliases = typedef_aliases(block);
    if aliases.is_empty() {
        return Err(format!(
            "cannot extract typedef alias at {extraction_source}:{line_number}: {detail}"
        ));
    }
    for alias in aliases {
        items.push(item(
            "typedef",
            &alias,
            extraction_source,
            line_number,
            &detail,
        ));
    }
    Ok(())
}

/// Record one enum declaration and, for key data formats, each format value.
fn extract_enum(
    block: &str,
    extraction_source: &str,
    line_number: usize,
    items: &mut Vec<SurfaceItem>,
) -> Result<(), String> {
    let name = match HEADER_PATTERNS.enum_name.captures(block) {
        Some(capture) => capture[1].to_owned(),
        // Named by its first enumerator, which the enum owns, rather than by
        // a position any upstream edit above it would move.
        None => format!(
            "anonymous-enum-{}",
            first_enumerator(block).ok_or_else(|| {
                format!("enum at {extraction_source}:{line_number} has no enumerator")
            })?
        ),
    };
    let detail = normalize_c(block)
        .map_err(|error| format!("normalize enum at {extraction_source}:{line_number}: {error}"))?;
    items.push(item("enum", &name, extraction_source, line_number, &detail));
    if name == "xmlSecKeyDataFormat" {
        for value in extract_identifiers(block, "xmlSecKeyDataFormat") {
            items.push(item(
                "key-format",
                &value,
                extraction_source,
                line_number,
                &name,
            ));
        }
    }
    Ok(())
}

/// The macro `name` and, when it names a klass, its class id.
fn extract_macro(
    name: &str,
    definition: &str,
    extraction_source: &str,
    line_number: usize,
    items: &mut Vec<SurfaceItem>,
) -> Result<(), String> {
    let detail = normalize_c(definition).map_err(|error| {
        format!("normalize macro at {extraction_source}:{line_number}: {error}")
    })?;
    items.push(item("macro", name, extraction_source, line_number, &detail));
    if is_class_id_macro(name, definition) {
        items.push(item(
            "class-id",
            name,
            extraction_source,
            line_number,
            &detail,
        ));
    }
    Ok(())
}

fn extract_header(donor: &Path, source: &str, items: &mut Vec<SurfaceItem>) -> Result<(), String> {
    let (extraction_source, content) = header_source(donor, source)?;
    let lines: Vec<_> = content.lines().collect();
    // Comments and literals blanked, line for line: a comment naming an
    // export macro declares nothing.
    let code = sanitize_c(&content);
    let code: Vec<_> = code.lines().collect();
    let conditions = preprocessor_conditions(&content)
        .map_err(|error| format!("parse conditions in {extraction_source}: {error}"))?;
    let HeaderPatterns {
        macro_name: macro_re,
        callback: callback_re,
        struct_name,
        ..
    } = &*HEADER_PATTERNS;

    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        let line_number = index + 1;
        let item_start = items.len();
        if let Some(capture) = macro_re.captures(line) {
            let name = &capture[1];
            // A string constant is recorded by its value alone
            // ([`extract_algorithm_uris`]), whatever form declares it.
            let constant = source == STRINGS_HEADER && STRING_CONSTANT_MACRO.is_match(line);
            if !constant && (name.starts_with("XMLSEC") || name.starts_with("xmlSec")) {
                let (definition, end) = collect_macro_definition(&lines, index);
                extract_macro(name, &definition, &extraction_source, line_number, items)?;
                index = end;
            }
        }
        if line.trim_start().starts_with("typedef enum") {
            let (block, end) = collect_declaration(&lines, index).map_err(|error| {
                format!("parse enum at {extraction_source}:{line_number}: {error}")
            })?;
            extract_enum(&block, &extraction_source, line_number, items)?;
            index = end;
        } else if let Some(capture) = struct_name.captures(line) {
            let (block, end) = collect_declaration(&lines, index).map_err(|error| {
                format!("parse struct at {extraction_source}:{line_number}: {error}")
            })?;
            let detail = normalize_c(&block).map_err(|error| {
                format!("normalize struct at {extraction_source}:{line_number}: {error}")
            })?;
            items.push(item(
                "struct-layout",
                capture.get(1).expect("struct capture").as_str(),
                &extraction_source,
                line_number,
                &detail,
            ));
            index = end;
        } else if line.contains("typedef") && line.contains("(*") {
            let (block, end) = collect_declaration(&lines, index).map_err(|error| {
                format!("parse callback at {extraction_source}:{line_number}: {error}")
            })?;
            let detail = normalize_c(&block).map_err(|error| {
                format!("normalize callback at {extraction_source}:{line_number}: {error}")
            })?;
            if let Some(capture) = callback_re.captures(&block) {
                items.push(item(
                    "callback",
                    &capture[1],
                    &extraction_source,
                    line_number,
                    &detail,
                ));
            }
            index = end;
        } else if line.trim_start().starts_with("typedef") {
            let (block, end) = collect_declaration(&lines, index).map_err(|error| {
                format!("parse typedef at {extraction_source}:{line_number}: {error}")
            })?;
            extract_typedef(&block, &extraction_source, line_number, items)?;
            index = end;
        } else if code[index].contains("_EXPORT") && !line.trim_start().starts_with('#') {
            let (block, end) = collect_declaration(&lines, index).map_err(|error| {
                format!("parse export at {extraction_source}:{line_number}: {error}")
            })?;
            extract_export(&block, source, &extraction_source, line_number, items)?;
            index = end;
        }
        for entry in &mut items[item_start..] {
            entry.conditions.clone_from(&conditions[line_number - 1]);
        }
        index += 1;
    }
    Ok(())
}

/// The directory of headers libxmlsec1 installs for its own libraries and
/// declares unstable for everyone else.
const PRIVATE_HEADERS: &str = "include/xmlsec/private";

/// The directories of private headers a build has: [`PRIVATE_HEADERS`] and
/// one beside the installed headers of each crypto backend. A build that has
/// not made headers private has none.
fn private_header_directories(donor: &Path) -> Result<Vec<String>, String> {
    let mut directories = Vec::new();
    if donor.join(PRIVATE_HEADERS).is_dir() {
        directories.push(PRIVATE_HEADERS.to_owned());
    }
    let root = donor.join("include/xmlsec");
    if !root.is_dir() {
        return Ok(directories);
    }
    for entry in fs::read_dir(&root).map_err(|error| format!("read {}: {error}", root.display()))? {
        let entry = entry.map_err(|error| error.to_string())?;
        if entry.path().join("private").is_dir() {
            let backend = entry
                .file_name()
                .into_string()
                .map_err(|name| format!("{} is not UTF-8", name.display()))?;
            directories.push(format!("include/xmlsec/{backend}/private"));
        }
    }
    Ok(directories)
}

/// Functions libxmlsec1's libraries export from headers that are not a
/// consumer's: those it does not install (`src/*.h`) and its private ones
/// ([`private_header_directories`]). Prebuilt backend libraries link against
/// the core's, so they are part of the binary surface even though no public
/// header declares them.
fn extract_internal_exports(donor: &Path, items: &mut Vec<SurfaceItem>) -> Result<(), String> {
    let mut headers = Vec::new();
    let mut directories = private_header_directories(donor)?;
    directories.push("src".to_owned());
    for directory in directories {
        let root = donor.join(&directory);
        for entry in
            fs::read_dir(&root).map_err(|error| format!("read {}: {error}", root.display()))?
        {
            let path = entry.map_err(|error| error.to_string())?.path();
            if path.extension().is_some_and(|extension| extension == "h") {
                let file_name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| format!("{} has no UTF-8 file name", path.display()))?;
                headers.push((format!("{directory}/{file_name}"), path));
            }
        }
    }
    headers.sort();
    let start = items.len();
    for (source, path) in headers {
        let content =
            fs::read_to_string(&path).map_err(|error| format!("read {source}: {error}"))?;
        let lines: Vec<_> = content.lines().collect();
        let code = sanitize_c(&content);
        let code: Vec<_> = code.lines().collect();
        let conditions = preprocessor_conditions(&content)
            .map_err(|error| format!("parse conditions in {source}: {error}"))?;
        let mut index = 0;
        while index < lines.len() {
            let line = lines[index];
            let line_number = index + 1;
            let exported = ["XMLSEC_EXPORT", "XMLSEC_CRYPTO_EXPORT"]
                .iter()
                .any(|marker| code[index].contains(marker));
            if exported && !line.trim_start().starts_with('#') {
                let (block, end) = collect_declaration(&lines, index)
                    .map_err(|error| format!("parse export at {source}:{line_number}: {error}"))?;
                if block.contains("_EXPORT_VAR") {
                    return Err(format!(
                        "{source}:{line_number} exports a variable from an internal header"
                    ));
                }
                let detail = normalize_c(&block).map_err(|error| {
                    format!("normalize export at {source}:{line_number}: {error}")
                })?;
                let name = exported_name(&block).ok_or_else(|| {
                    format!("cannot extract exported symbol at {source}:{line_number}: {detail}")
                })?;
                let mut entry = item("internal-export", &name, &source, line_number, &detail);
                entry.conditions.clone_from(&conditions[index]);
                items.push(entry);
                index = end;
            }
            index += 1;
        }
    }
    if items.len() == start {
        return Err("no internal backend exports discovered".to_owned());
    }
    Ok(())
}

#[derive(Debug)]
struct PreprocessorFrame {
    branches: Vec<String>,
    saw_else: bool,
}

fn preprocessor_conditions(content: &str) -> Result<Vec<Vec<String>>, String> {
    let lines: Vec<_> = content.lines().collect();
    let directive = Regex::new(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")
        .expect("valid preprocessor condition regex");
    let mut contexts = vec![Vec::new(); lines.len()];
    let mut stack: Vec<PreprocessorFrame> = Vec::new();
    let mut index = 0_usize;
    while index < lines.len() {
        let start = index;
        let mut logical = String::new();
        loop {
            let physical = lines[index].trim_end();
            let continued = physical.ends_with('\\');
            let fragment = physical.strip_suffix('\\').unwrap_or(physical).trim();
            if !logical.is_empty() {
                logical.push(' ');
            }
            logical.push_str(fragment);
            if !continued {
                break;
            }
            index += 1;
            if index == lines.len() {
                return Err(format!(
                    "preprocessor directive at line {} has a dangling continuation",
                    start + 1
                ));
            }
        }

        if let Some(capture) = directive.captures(&logical) {
            let kind = capture.get(1).expect("directive kind").as_str();
            let normalized = normalize_c(&logical).map_err(|error| {
                format!(
                    "normalize preprocessor directive at line {}: {error}",
                    start + 1
                )
            })?;
            match kind {
                "if" | "ifdef" | "ifndef" => stack.push(PreprocessorFrame {
                    branches: vec![normalized],
                    saw_else: false,
                }),
                "elif" => {
                    let frame = stack
                        .last_mut()
                        .ok_or_else(|| format!("unmatched #elif at line {}", start + 1))?;
                    if frame.saw_else {
                        return Err(format!("#elif after #else at line {}", start + 1));
                    }
                    frame.branches.push(normalized);
                }
                "else" => {
                    let frame = stack
                        .last_mut()
                        .ok_or_else(|| format!("unmatched #else at line {}", start + 1))?;
                    if frame.saw_else {
                        return Err(format!("duplicate #else at line {}", start + 1));
                    }
                    frame.saw_else = true;
                    frame.branches.push(normalized);
                }
                "endif" => {
                    stack
                        .pop()
                        .ok_or_else(|| format!("unmatched #endif at line {}", start + 1))?;
                }
                _ => unreachable!(),
            }
        }

        let active = stack
            .iter()
            .flat_map(|frame| frame.branches.iter().cloned())
            .collect::<Vec<_>>();
        for context in &mut contexts[start..=index] {
            context.clone_from(&active);
        }
        index += 1;
    }
    if !stack.is_empty() {
        return Err(format!(
            "{} unterminated preprocessor condition(s)",
            stack.len()
        ));
    }
    Ok(contexts)
}

fn is_class_id_macro(name: &str, definition: &str) -> bool {
    if !name.starts_with("xmlSec") || !name.ends_with("Id") {
        return false;
    }
    definition
        .split_once(name)
        .is_some_and(|(_, replacement)| !replacement.starts_with('('))
}

fn is_registry_api(name: &str) -> bool {
    name.contains("Register")
        || name.starts_with("xmlSecKeyDataIds")
        || name.starts_with("xmlSecTransformIds")
}

fn render_configured_header(template: &str, configure: &str) -> Result<String, String> {
    let version = Regex::new(r"AC_INIT\(\[xmlsec1\],\[([0-9]+)\.([0-9]+)\.([0-9]+)\]")
        .expect("valid configured version regex")
        .captures(configure)
        .ok_or("configure.ac has no three-part xmlsec1 version")?;
    let major = version[1]
        .parse::<u32>()
        .map_err(|error| format!("parse major version: {error}"))?;
    let minor = version[2]
        .parse::<u32>()
        .map_err(|error| format!("parse minor version: {error}"))?;
    let subminor = version[3]
        .parse::<u32>()
        .map_err(|error| format!("parse subminor version: {error}"))?;
    for required in [
        "XMLSEC_VERSION_MAJOR=$(echo $PACKAGE_VERSION | cut -d. -f1)",
        "XMLSEC_VERSION_MINOR=$(echo $PACKAGE_VERSION | cut -d. -f2)",
        "XMLSEC_VERSION_SUBMINOR=$(echo $PACKAGE_VERSION | cut -d. -f3)",
        "XMLSEC_VERSION=\"$PACKAGE_VERSION\"",
        "XMLSEC_VERSION_CURRENT=$((10000 * XMLSEC_VERSION_MAJOR + 100 * XMLSEC_VERSION_MINOR + XMLSEC_VERSION_SUBMINOR))",
    ] {
        if !configure.contains(required) {
            return Err(format!(
                "configure.ac version contract is missing: {required}"
            ));
        }
    }

    // The libtool age: the release has none, master counts its subminors.
    let age = if configure.contains("XMLSEC_VERSION_INFO=\"${XMLSEC_VERSION_CURRENT}:0:0\"") {
        0
    } else if configure
        .contains("XMLSEC_VERSION_INFO=\"${XMLSEC_VERSION_CURRENT}:0:${XMLSEC_VERSION_SUBMINOR}\"")
    {
        subminor
    } else {
        return Err("configure.ac has no known XMLSEC_VERSION_INFO rule".to_owned());
    };

    let semantic_version = format!("{major}.{minor}.{subminor}");
    let version_current = major
        .checked_mul(10_000)
        .and_then(|value| {
            minor
                .checked_mul(100)
                .and_then(|minor| value.checked_add(minor))
        })
        .and_then(|value| value.checked_add(subminor))
        .ok_or("configured version info exceeds u32")?;
    let version_info = format!("{version_current}:0:{age}");
    let substitutions = [
        ("@XMLSEC_VERSION@", semantic_version.as_str()),
        (
            "@XMLSEC_VERSION_MAJOR@",
            version.get(1).expect("major capture").as_str(),
        ),
        (
            "@XMLSEC_VERSION_MINOR@",
            version.get(2).expect("minor capture").as_str(),
        ),
        (
            "@XMLSEC_VERSION_SUBMINOR@",
            version.get(3).expect("subminor capture").as_str(),
        ),
        ("@XMLSEC_VERSION_INFO@", version_info.as_str()),
    ];
    let mut rendered = template.to_owned();
    for (placeholder, value) in substitutions {
        rendered = rendered.replace(placeholder, value);
    }
    let unresolved = Regex::new(r"@([A-Z0-9_]+)@").expect("valid placeholder regex");
    if let Some(capture) = unresolved.captures(&rendered) {
        return Err(format!("unresolved Autoconf placeholder {}", &capture[1]));
    }
    Ok(rendered)
}

fn extract_build_defines(donor: &Path, items: &mut Vec<SurfaceItem>) -> Result<(), String> {
    let source = "configure.ac";
    let content = fs::read_to_string(donor.join(source))
        .map_err(|error| format!("read donor {source}: {error}"))?;
    items.extend(extract_build_defines_from_content(&content));
    Ok(())
}

fn extract_build_defines_from_content(content: &str) -> Vec<SurfaceItem> {
    let regex =
        Regex::new(r#"-D(XMLSEC_[A-Z0-9_]+)(?:=[^\s"']+)?"#).expect("valid compiler define regex");
    let mut items = Vec::new();
    for (index, line) in content.lines().enumerate() {
        for capture in regex.captures_iter(line) {
            items.push(item(
                "build-define",
                &capture[1],
                "configure.ac",
                index + 1,
                line.trim(),
            ));
        }
    }
    items
}

/// The header declaring the string constants. A ledger item names it whether
/// the build exports the constants as variables, whose values are in
/// [`STRING_VALUES`], or defines them as macros: the value is the contract,
/// so a build that only changes the form records the same item.
const STRINGS_HEADER: &str = "include/xmlsec/strings.h";
/// The values of the string constants a build exports as variables.
const STRING_VALUES: &str = "src/strings.c";

/// A string constant defined as a macro over one literal.
static STRING_CONSTANT_MACRO: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(
        r#"(?m)^#define[ \t]+(xmlSec[A-Za-z0-9_]+)[ \t]+\(\(const xmlChar \*\)[ \t]*("(?:[^"\\\n]|\\.)*")\)[ \t]*$"#,
    )
    .expect("valid string constant macro regex")
});

fn extract_algorithm_uris(donor: &Path, items: &mut Vec<SurfaceItem>) -> Result<(), String> {
    let exported = donor.join(STRING_VALUES).is_file();
    let source = if exported {
        STRING_VALUES
    } else {
        STRINGS_HEADER
    };
    let content = fs::read_to_string(donor.join(source))
        .map_err(|error| format!("read donor {source}: {error}"))?;
    let macro_regex = Regex::new(r#"(?m)^#define\s+([A-Z][A-Z0-9_]+)\s+"((?:[^"\\]|\\.)*)""#)
        .expect("valid string macro regex");
    let macros: BTreeMap<_, _> = macro_regex
        .captures_iter(&content)
        .map(|capture| Ok((capture[1].to_owned(), decode_c_literal(&capture[2])?)))
        .collect::<Result<_, String>>()?;
    // The initializer ends at the first semicolon outside a string literal.
    let variable = Regex::new(
        r#"(?m)^const xmlChar (xmlSec[A-Za-z0-9_]+)\[\]\s*=\s*((?:"(?:[^"\\]|\\.)*"|[^;"])+);"#,
    )
    .expect("valid string declaration regex");
    let regex = if exported {
        &variable
    } else {
        &*STRING_CONSTANT_MACRO
    };
    let found = items.len();
    // An algorithm or transform identifier is a URI the classification
    // judges; every other string is a name or namespace of the wire format,
    // recorded so that a value one build changed is an item of each build.
    let uri = Regex::new(r"^xmlSec(?:Href[A-Za-z0-9_]+|XPath2?Ns)$").expect("valid URI name regex");
    // Matches start at line beginnings, so the line is one plus the newlines
    // before it; counting only the gap since the previous match stays linear.
    let mut counted = 0;
    let mut line = 1;
    for capture in regex.captures_iter(&content) {
        let start = capture.get(0).expect("whole URI capture").start();
        line += content[counted..start].matches('\n').count();
        counted = start;
        let value = resolve_c_string_expression(&capture[2], &macros)?;
        // A wire string may be empty (`xmlSecStringEmpty`); a URI may not.
        let kind = if uri.is_match(&capture[1]) {
            if value.is_empty() {
                return Err(format!("empty URI {}: {}", &capture[1], &capture[2]));
            }
            "algorithm-uri"
        } else {
            "wire-string"
        };
        items.push(item(kind, &capture[1], STRINGS_HEADER, line, &value));
    }
    if items.len() == found {
        return Err(format!("{source} gives no string constant"));
    }
    Ok(())
}

/// The characters the body of a C string literal stands for (C11 6.4.4.4):
/// the simple escapes and the octal and hexadecimal ones, so a value is
/// recorded as exported, whatever its spelling. A wire string is ASCII; an
/// escape outside it is refused.
fn decode_c_literal(body: &str) -> Result<String, String> {
    let mut decoded = String::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            decoded.push(c);
            continue;
        }
        let escape = chars
            .next()
            .ok_or_else(|| format!("a C literal ends in a backslash: {body}"))?;
        let code: u32 = match escape {
            'n' => 0x0a,
            't' => 0x09,
            'r' => 0x0d,
            'a' => 0x07,
            'b' => 0x08,
            'f' => 0x0c,
            'v' => 0x0b,
            '\\' | '"' | '\'' | '?' => u32::from(escape),
            'x' => {
                let mut digits = String::new();
                while let Some(&digit) = chars.peek().filter(|digit| digit.is_ascii_hexdigit()) {
                    digits.push(digit);
                    chars.next();
                }
                u32::from_str_radix(&digits, 16)
                    .map_err(|_| format!("a hexadecimal escape without digits: {body}"))?
            }
            '0'..='7' => {
                let mut digits = String::from(escape);
                while digits.len() < 3
                    && let Some(&digit) = chars.peek().filter(|digit| ('0'..='7').contains(*digit))
                {
                    digits.push(digit);
                    chars.next();
                }
                u32::from_str_radix(&digits, 8).expect("octal digits")
            }
            other => return Err(format!("unknown escape \\{other} in a C literal: {body}")),
        };
        let decoded_char = char::from_u32(code)
            .filter(char::is_ascii)
            .ok_or_else(|| format!("a non-ASCII escape in a C literal: {body}"))?;
        decoded.push(decoded_char);
    }
    Ok(decoded)
}

fn resolve_c_string_expression(
    expression: &str,
    macros: &BTreeMap<String, String>,
) -> Result<String, String> {
    let token =
        Regex::new(r#"([A-Z][A-Z0-9_]+)|"((?:[^"\\]|\\.)*)""#).expect("valid C string token regex");
    let mut value = String::new();
    let mut cursor = 0;
    for capture in token.captures_iter(expression) {
        let whole = capture.get(0).expect("whole token capture");
        if !expression[cursor..whole.start()].trim().is_empty() {
            return Err(format!(
                "unparsed token in C string expression: {expression}"
            ));
        }
        cursor = whole.end();
        if let Some(literal) = capture.get(2) {
            value.push_str(&decode_c_literal(literal.as_str())?);
        } else {
            let name = capture.get(1).expect("macro token").as_str();
            value.push_str(
                macros
                    .get(name)
                    .ok_or_else(|| format!("unresolved string macro {name} in {expression}"))?,
            );
        }
    }
    if !expression[cursor..].trim().is_empty() {
        return Err(format!(
            "unparsed trailing token in C string expression: {expression}"
        ));
    }
    Ok(value)
}

fn extract_cli(donor: &Path, items: &mut Vec<SurfaceItem>) -> Result<(), String> {
    let source = "apps/xmlsec.c";
    let content = fs::read_to_string(donor.join(source))
        .map_err(|error| format!("read donor {source}: {error}"))?;
    let command = Regex::new(r#"strcmp\(cmd, \"([^\"]+)\"\)"#).expect("valid command regex");
    for (index, line) in content.lines().enumerate() {
        for capture in command.captures_iter(line) {
            items.push(item(
                "cli-command",
                &capture[1],
                source,
                index + 1,
                line.trim(),
            ));
        }
    }
    items.extend(extract_cli_options_from_content(&content)?);
    items.extend(extract_cli_exit_statuses(&content)?);
    Ok(())
}

fn extract_cli_options_from_content(content: &str) -> Result<Vec<SurfaceItem>, String> {
    let lines: Vec<_> = content.lines().collect();
    let declaration =
        Regex::new(r"^static\s+xmlSecAppCmdLineParam\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*\{")
            .expect("valid CLI option declaration regex");
    let full_name = Regex::new(
        r#"(?s)^static\s+xmlSecAppCmdLineParam\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*\{\s*[^,]+,\s*\"([^\"]+)\"\s*,"#,
    )
    .expect("valid CLI option name regex");
    let mut items = Vec::new();
    let mut index = 0_usize;
    while index < lines.len() {
        if !declaration.is_match(lines[index].trim_start()) {
            index += 1;
            continue;
        }
        let (block, end) = collect_declaration(&lines, index)
            .map_err(|error| format!("parse CLI option at apps/xmlsec.c:{}: {error}", index + 1))?;
        // fullName is the stable option identity; retaining the whole initializer
        // below also captures aliases, argument grammar, topics, type, and flags.
        let name = full_name
            .captures(&block)
            .and_then(|capture| capture.get(1))
            .ok_or_else(|| {
                format!(
                    "CLI option at apps/xmlsec.c:{} has no literal full name",
                    index + 1
                )
            })?
            .as_str();
        let detail = normalize_c(&block).map_err(|error| {
            format!(
                "normalize CLI option at apps/xmlsec.c:{}: {error}",
                index + 1
            )
        })?;
        items.push(item(
            "cli-option",
            name,
            "apps/xmlsec.c",
            index + 1,
            &detail,
        ));
        index = end + 1;
    }
    Ok(items)
}

fn extract_cli_exit_statuses(content: &str) -> Result<Vec<SurfaceItem>, String> {
    let definitions = [
        // `main`'s success: the line after the command it executed returned.
        (
            "success",
            r"(?s)ret = xmlSecAppExecute\(command, [^;]*\);\s*if\(ret < 0\) \{\s*goto done;\s*\}\s*/\* success! \*/\r?\n(?P<target>[ \t]*res = 0;)",
            "0",
            0,
        ),
        // An unknown command leaves `res` at its failure value.
        (
            "unknown-command",
            r#"(?s)if\(command == xmlSecAppCommandUnknown\) \{\s*fprintf\(stderr, "Error: unknown command[^;]*;\s*xmlSecAppPrintUsage\(\);\r?\n(?P<target>[ \t]*goto done;)"#,
            "1 after printing usage",
            1,
        ),
        (
            "failure",
            r"(?m)^(?P<target>[ \t]*int res = 1;)$",
            "1 for invalid parameters, missing input, initialization, or processing failure",
            1,
        ),
    ];
    definitions
        .into_iter()
        .map(|(name, pattern, detail, exit_code)| {
            let regex = Regex::new(pattern).expect("valid CLI evidence regex");
            let mut matches = regex.captures_iter(content);
            let capture = matches
                .next()
                .ok_or_else(|| format!("donor CLI {name} exit path is missing"))?;
            if matches.next().is_some() {
                return Err(format!("donor CLI {name} exit path is ambiguous"));
            }
            let target = capture.name("target").expect("CLI target capture");
            let line = content[..target.start()].lines().count() + 1;
            let mut status = item("cli-exit-status", name, "apps/xmlsec.c", line, detail);
            status.exit_code = Some(exit_code);
            Ok(status)
        })
        .collect()
}

fn extract_test_families(donor: &Path, items: &mut Vec<SurfaceItem>) -> Result<(), String> {
    let tests = donor.join("tests");
    for entry in fs::read_dir(&tests).map_err(|error| format!("read donor tests: {error}"))? {
        let entry = entry.map_err(|error| error.to_string())?;
        if entry
            .file_type()
            .map_err(|error| error.to_string())?
            .is_dir()
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            items.push(item(
                "test-family",
                &name,
                &format!("tests/{name}/"),
                1,
                "upstream test directory",
            ));
        }
    }
    items.extend(required_test_runner_items(&tests)?);
    Ok(())
}

/// The runners of the CLI tier gate.
fn required_test_runner_items(tests: &Path) -> Result<Vec<SurfaceItem>, String> {
    ["testDSig.sh", "testEnc.sh", "testKeys.sh"]
        .into_iter()
        .map(|script| {
            if !tests.join(script).is_file() {
                return Err(format!("donor test runner tests/{script} is missing"));
            }
            Ok(item(
                "test-family",
                script,
                &format!("tests/{script}"),
                1,
                "upstream runner family",
            ))
        })
        .collect()
}

/// A rule's item filter: the kinds, and the regular expressions over the
/// name or detail, over the detail alone and over the source.
struct Matcher<'a> {
    kinds: &'a [String],
    name: Option<Regex>,
    detail: Option<Regex>,
    source: Option<Regex>,
}

impl<'a> Matcher<'a> {
    fn new(
        id: &str,
        kinds: &'a [String],
        (name, detail): (Option<&String>, Option<&String>),
        source: Option<&String>,
    ) -> Result<Self, String> {
        let compile = |what: &str, value: Option<&String>| {
            value
                .map(|value| {
                    Regex::new(value).map_err(|error| format!("rule {id} {what} regex: {error}"))
                })
                .transpose()
        };
        Ok(Self {
            kinds,
            name: compile("name", name)?,
            detail: compile("detail", detail)?,
            source: compile("source", source)?,
        })
    }

    fn matches(&self, entry: &SurfaceItem) -> bool {
        self.kinds.iter().any(|kind| kind == &entry.kind)
            && self
                .name
                .as_ref()
                .is_none_or(|regex| regex.is_match(&entry.name) || regex.is_match(&entry.detail))
            && self
                .detail
                .as_ref()
                .is_none_or(|regex| regex.is_match(&entry.detail))
            && self
                .source
                .as_ref()
                .is_none_or(|regex| regex.is_match(&entry.source))
    }
}

/// How an item is reported when no rule covers it.
fn describe_item(entry: &SurfaceItem) -> String {
    format!(
        "{} {} at {}:{} ({})",
        entry.kind,
        entry.name,
        entry.source,
        entry.line,
        entry.only_in.map_or("both builds", Build::name)
    )
}

/// Records `rule` in the ledger's `divergences` table and returns its id.
fn record_divergence(
    rule: &DivergenceRule,
    divergences: &mut BTreeMap<String, Divergence>,
) -> String {
    divergences.insert(
        rule.id.clone(),
        Divergence {
            only_in: rule.only_in,
            followed: rule.followed,
            rationale: rule.rationale.clone(),
        },
    );
    rule.id.clone()
}

/// Fails, naming all of them, on items no classification rule or (for an
/// item of one build) no divergence covers, and on a classification or
/// divergence rule that covered nothing.
fn require_coverage(
    rules: &RulesFile,
    (unmatched, uncovered): (&[String], &[String]),
    (rule_matches, divergence_matches): (&[usize], &[usize]),
) -> Result<(), String> {
    if !unmatched.is_empty() {
        return Err(format!(
            "{} items matched no classification rule:\n{}",
            unmatched.len(),
            unmatched.join("\n")
        ));
    }
    if !uncovered.is_empty() {
        return Err(format!(
            "{} items of one build matched no divergence rule:\n{}",
            uncovered.len(),
            uncovered.join("\n")
        ));
    }
    if let Some(index) = rule_matches.iter().position(|&count| count == 0) {
        return Err(format!(
            "classification rule {} matched no surface item",
            rules.rules[index].id
        ));
    }
    if let Some(index) = divergence_matches.iter().position(|&count| count == 0) {
        return Err(format!(
            "divergence rule {} matched no item of its build",
            rules.divergences[index].id
        ));
    }
    Ok(())
}

/// The item filters of the classification rules and of the divergences.
fn matchers(rules: &RulesFile) -> Result<(Vec<Matcher<'_>>, Vec<Matcher<'_>>), String> {
    let classifications = rules
        .rules
        .iter()
        .map(|rule| {
            Matcher::new(
                &rule.id,
                &rule.kinds,
                (rule.name_regex.as_ref(), None),
                rule.source_regex.as_ref(),
            )
        })
        .collect::<Result<Vec<_>, String>>()?;
    // A divergence id names one decision: two rules under one id would record
    // one rule's `followed` for the other's items.
    let mut ids = BTreeSet::new();
    if let Some(rule) = rules.divergences.iter().find(|rule| !ids.insert(&rule.id)) {
        return Err(format!("duplicate divergence id {}", rule.id));
    }
    let divergences = rules
        .divergences
        .iter()
        .map(|rule| {
            Matcher::new(
                &rule.id,
                &rule.kinds,
                (rule.name_regex.as_ref(), rule.detail_regex.as_ref()),
                rule.source_regex.as_ref(),
            )
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((classifications, divergences))
}

fn classify(
    surface: Vec<SurfaceItem>,
    rules: RulesFile,
    upstream: Upstream,
) -> Result<Ledger, String> {
    let (compiled, compiled_divergences) = matchers(&rules)?;
    let mut items = Vec::with_capacity(surface.len());
    let mut classifications = BTreeMap::new();
    let mut divergences = BTreeMap::new();
    let mut rule_matches = vec![0_usize; compiled.len()];
    let mut divergence_matches = vec![0_usize; compiled_divergences.len()];
    // Every uncovered item is reported at once, so a new upstream build is
    // reviewed in one pass.
    let mut unmatched = Vec::new();
    let mut uncovered = Vec::new();
    for entry in surface {
        // An item of one build needs a reviewed divergence naming that build;
        // it is found first, since a rule may select by whether it is followed.
        let divergence_index = match entry.only_in {
            None => None,
            Some(build) => {
                let found = rules
                    .divergences
                    .iter()
                    .zip(&compiled_divergences)
                    .position(|(rule, matcher)| rule.only_in == build && matcher.matches(&entry));
                let Some(index) = found else {
                    uncovered.push(describe_item(&entry));
                    continue;
                };
                Some(index)
            }
        };
        let followed = divergence_index.map(|index| rules.divergences[index].followed);
        let Some(rule_index) = rules
            .rules
            .iter()
            .zip(&compiled)
            .position(|(rule, matcher)| {
                matcher.matches(&entry)
                    && rule.followed.is_none_or(|wanted| followed == Some(wanted))
            })
        else {
            unmatched.push(describe_item(&entry));
            continue;
        };
        let rule = &rules.rules[rule_index];
        rule_matches[rule_index] += 1;
        if !rules.evidence.contains_key(&rule.evidence) {
            return Err(format!(
                "rule {} references missing evidence {}",
                rule.id, rule.evidence
            ));
        }
        classifications.insert(
            rule.id.clone(),
            Classification {
                outcome: rule.outcome,
                rationale: rule.rationale.clone(),
                evidence: rule.evidence.clone(),
            },
        );
        let divergence = divergence_index.map(|index| {
            divergence_matches[index] += 1;
            record_divergence(&rules.divergences[index], &mut divergences)
        });
        items.push(LedgerItem {
            kind: entry.kind,
            name: entry.name,
            source: entry.source,
            detail: entry.detail,
            conditions: entry.conditions,
            exit_code: entry.exit_code,
            only_in: entry.only_in,
            classification: rule.id.clone(),
            divergence,
        });
    }
    require_coverage(
        &rules,
        (&unmatched, &uncovered),
        (&rule_matches, &divergence_matches),
    )?;
    Ok(Ledger {
        schema_version: 4,
        upstream,
        generated_by: "xml-sec-capability-ledger/4".into(),
        evidence: rules.evidence,
        classifications,
        divergences,
        items,
    })
}

fn collect_macro_definition(lines: &[&str], start: usize) -> (String, usize) {
    let mut end = start;
    let mut block = String::new();
    while end < lines.len() {
        block.push_str(lines[end]);
        block.push('\n');
        if !lines[end].trim_end().ends_with('\\') {
            break;
        }
        end += 1;
    }
    (block, end)
}

fn collect_declaration(lines: &[&str], start: usize) -> Result<(String, usize), String> {
    let mut block = String::new();
    let mut in_block_comment = false;
    let mut quote = None;
    let mut escaped = false;
    let mut braces = 0_usize;
    let mut parentheses = 0_usize;
    let mut brackets = 0_usize;

    for (end, line) in lines.iter().enumerate().skip(start) {
        block.push_str(line);
        block.push('\n');
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            if in_block_comment {
                if ch == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    in_block_comment = false;
                }
                continue;
            }
            if let Some(delimiter) = quote {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == delimiter {
                    quote = None;
                }
                continue;
            }
            if ch == '/' && chars.peek() == Some(&'*') {
                chars.next();
                in_block_comment = true;
                continue;
            }
            if ch == '/' && chars.peek() == Some(&'/') {
                break;
            }
            match ch {
                '\'' | '"' => quote = Some(ch),
                '{' => braces += 1,
                '}' => braces = braces.saturating_sub(1),
                '(' => parentheses += 1,
                ')' => parentheses = parentheses.saturating_sub(1),
                '[' => brackets += 1,
                ']' => brackets = brackets.saturating_sub(1),
                ';' if braces == 0 && parentheses == 0 && brackets == 0 => {
                    return Ok((block, end));
                }
                _ => {}
            }
        }
    }
    Err("declaration has no top-level semicolon".into())
}

fn typedef_aliases(declaration: &str) -> Vec<String> {
    let sanitized = sanitize_c(declaration);
    let alias = Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\]\s*)?$")
        .expect("valid typedef alias regex");
    let mut aliases = Vec::new();
    let mut segment_start = sanitized.find("typedef").map_or(0, |start| start + 7);
    let scan_start = segment_start;
    let mut braces = 0_usize;
    let mut parentheses = 0_usize;
    let mut brackets = 0_usize;
    for (index, ch) in sanitized
        .char_indices()
        .skip_while(|(index, _)| *index < scan_start)
    {
        match ch {
            '{' => braces += 1,
            '}' => braces = braces.saturating_sub(1),
            '(' => parentheses += 1,
            ')' => parentheses = parentheses.saturating_sub(1),
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            ',' | ';' if braces == 0 && parentheses == 0 && brackets == 0 => {
                if let Some(capture) = alias.captures(sanitized[segment_start..index].trim()) {
                    aliases.push(capture[1].to_owned());
                }
                segment_start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    aliases
}

fn sanitize_c(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    let mut in_block_comment = false;
    let mut in_line_comment = false;
    let mut quote = None;
    let mut escaped = false;
    while let Some(ch) = chars.next() {
        if in_line_comment {
            if ch == '\\' && chars.peek() == Some(&'\n') {
                // Line splicing precedes comment removal (C11 5.1.1.2), so
                // the comment goes on; the line break stays for line numbers.
                output.push(' ');
                output.push('\n');
                chars.next();
            } else if ch == '\n' {
                in_line_comment = false;
                output.push(ch);
            } else {
                output.push(' ');
            }
        } else if in_block_comment {
            if ch == '*' && chars.peek() == Some(&'/') {
                output.push(' ');
                output.push(' ');
                chars.next();
                in_block_comment = false;
            } else if ch == '\n' {
                output.push(ch);
            } else {
                output.push(' ');
            }
        } else if let Some(delimiter) = quote {
            // A literal continued with a backslash-newline keeps its line
            // break, so the output stays line for line with the input.
            output.push(if ch == '\n' { '\n' } else { ' ' });
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == delimiter {
                quote = None;
            }
        } else if ch == '/' && chars.peek() == Some(&'*') {
            output.push(' ');
            output.push(' ');
            chars.next();
            in_block_comment = true;
        } else if ch == '/' && chars.peek() == Some(&'/') {
            output.push(' ');
            output.push(' ');
            chars.next();
            in_line_comment = true;
        } else if ch == '\'' || ch == '"' {
            output.push(' ');
            quote = Some(ch);
        } else {
            output.push(ch);
        }
    }
    output
}

fn normalize_c(value: &str) -> Result<String, String> {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    let mut quote = None;
    let mut escaped = false;
    let mut in_block_comment = false;
    let mut in_line_comment = false;
    let mut pending_space = false;

    while let Some(ch) = chars.next() {
        if in_line_comment {
            if ch == '\\' && chars.peek() == Some(&'\n') {
                chars.next();
            } else if ch == '\n' {
                in_line_comment = false;
                pending_space = true;
            }
            continue;
        }
        if in_block_comment {
            if ch == '*' && chars.peek() == Some(&'/') {
                chars.next();
                in_block_comment = false;
                pending_space = true;
            }
            continue;
        }
        if let Some(delimiter) = quote {
            output.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == delimiter {
                quote = None;
            }
            continue;
        }

        if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            in_block_comment = true;
            pending_space = true;
        } else if ch == '/' && chars.peek() == Some(&'/') {
            chars.next();
            in_line_comment = true;
            pending_space = true;
        } else if ch == '\'' || ch == '"' {
            if pending_space && !output.is_empty() {
                output.push(' ');
            }
            pending_space = false;
            output.push(ch);
            quote = Some(ch);
        } else if ch == '\\' && chars.peek() == Some(&'\n') {
            // A line splice is deleted, not read as white space (C17
            // 5.1.1.2, phase 2): it may stand inside a token.
            chars.next();
        } else if ch.is_whitespace() {
            pending_space = true;
        } else {
            if pending_space && !output.is_empty() {
                output.push(' ');
            }
            pending_space = false;
            output.push(ch);
        }
    }

    if in_block_comment {
        return Err("unterminated block comment".into());
    }
    if let Some(delimiter) = quote {
        return Err(format!("unterminated {delimiter} literal"));
    }
    Ok(output)
}

fn exported_name(declaration: &str) -> Option<String> {
    let function = Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(").expect("valid function regex");
    let mut depth = 0_usize;
    let mut cursor = 0_usize;
    for capture in function.captures_iter(declaration) {
        let whole = capture.get(0).expect("whole function capture");
        for byte in declaration[cursor..whole.start()].bytes() {
            match byte {
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        if depth == 0 && capture[1].starts_with("xmlSec") {
            return Some(capture[1].to_owned());
        }
        // The regex includes the opening parenthesis, so account for it before
        // scanning the gap that precedes the next candidate.
        depth += 1;
        cursor = whole.end();
    }
    let variable =
        Regex::new(r"(xmlSec[A-Za-z0-9_]*)\s*(?:\[\])?\s*;").expect("valid variable regex");
    variable
        .captures(declaration)
        .map(|capture| capture[1].to_owned())
}

fn extract_identifiers(block: &str, prefix: &str) -> Vec<String> {
    let regex =
        Regex::new(&format!(r"\b({prefix}[A-Za-z0-9_]+)\b")).expect("valid identifier regex");
    regex
        .captures_iter(block)
        .map(|capture| capture[1].to_owned())
        .filter(|identifier| identifier != prefix)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The first enumerator of an enum declaration, comments removed.
fn first_enumerator(block: &str) -> Option<String> {
    let code = sanitize_c(block);
    let body = &code[code.find('{')? + 1..];
    let start = body.find(|c: char| c.is_ascii_alphabetic() || c == '_')?;
    let identifier = &body[start..];
    let end = identifier
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(identifier.len());
    Some(identifier[..end].to_owned())
}

fn item(kind: &str, name: &str, source: &str, line: usize, detail: &str) -> SurfaceItem {
    SurfaceItem {
        kind: kind.into(),
        name: name.into(),
        source: source.into(),
        line,
        detail: detail.into(),
        exit_code: None,
        conditions: Vec::new(),
        only_in: None,
    }
}

#[cfg(test)]
mod tests;
