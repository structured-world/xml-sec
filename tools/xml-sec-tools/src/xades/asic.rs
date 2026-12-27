//! `ASiC` containers in both directions with libdigidocpp.
//!
//! `xades asic [--results DIR]` builds it from the source in
//! `LIBDIGIDOCPP_SOURCE_DIR` against the libxmlsec1 pkg-config finds. The
//! `asic_probe` example signs containers with the creation fixtures and
//! reports xml-sec's outcome of each; `digidoc-tool` must report the outcome
//! [`CASES`] records for the same bytes, differences included. Then
//! `digidoc-tool` signs `containers/digidoc.asice` and must accept it. Nothing
//! is fetched: the trusted list `digidoc-tool` insists on is one the probe
//! signs for the fixture CAs.
//!
//! `xades asic-verify CONTAINER [--results DIR]` is xml-sec's verdict on that
//! container. It is a command of its own so it can run where libdigidocpp's
//! code never did: a machine that built and ran it could have changed the
//! verifier.

use super::creation::{STORE_PASSWORD, signer_store};
use super::process::{self, DEADLINE, Logged};
use super::{Build, Corpus, absolute, line};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// What `digidoc-tool` finds wrong in a container.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Finding {
    /// A Reference's digest does not match the file's bytes.
    Digest,
    /// No file of the container has the name a Reference gives.
    Member,
    /// libxmlsec1 is not allowed to read the file a Reference names: this
    /// libdigidocpp does not enable remote URIs, which newer libxmlsec1
    /// versions refuse by default. No file is compared then.
    Refused,
    /// The `SignatureValue` does not verify.
    Signature,
    /// A file of the container that no Reference names.
    Uncovered,
    /// A Reference that names no file of the container.
    Dangling,
    /// The container is refused because a file's bytes do not match its CRC.
    Corrupt,
    /// Any other diagnostic, as printed.
    Other(String),
}

/// One container of `asic_probe create` and its outcome in both.
struct Case {
    container: &'static str,
    /// The signature's status in xml-sec.
    status: &'static str,
    findings: &'static [Finding],
    /// What libdigidocpp's master reports instead, where it differs from the
    /// newest release. Either is accepted; once released, it replaces
    /// `findings`.
    unreleased: Option<&'static [Finding]>,
}

const fn case(container: &'static str, status: &'static str, findings: &'static [Finding]) -> Case {
    Case {
        container,
        status,
        findings,
        unreleased: None,
    }
}

const CASES: [Case; 11] = [
    case("simple.asics", "valid", &[]),
    case("extended.asice", "valid", &[]),
    case("escaped.asice", "valid", &[]),
    case("literal-escape.asice", "valid", &[]),
    // libdigidocpp compares the decoded URI with the file names as a string;
    // RFC 3986 section 5.2.2 resolves `/contract.txt` to the root's file.
    case(
        "root-path.asice",
        "valid",
        &[Finding::Member, Finding::Uncovered, Finding::Dangling],
    ),
    case(
        "changed.asics",
        "ReferenceDigestMismatch",
        &[Finding::Digest],
    ),
    case(
        "changed.asice",
        "ReferenceDigestMismatch",
        &[Finding::Digest],
    ),
    case(
        "missing.asice",
        "ReferenceUnavailable",
        &[Finding::Member, Finding::Dangling],
    ),
    // Whether every file is signed is a check of the container, which the
    // application makes over the References xml-sec reports.
    case("unsigned.asice", "valid", &[Finding::Uncovered]),
    case("forged.asice", "SignatureMismatch", &[Finding::Signature]),
    // structured-asic refuses bytes that fail their CRC, so the signature
    // never sees them. libdigidocpp 4.5.2 digests them; its master refuses
    // the container.
    Case {
        unreleased: Some(&[Finding::Corrupt]),
        ..case("damaged.asice", "ReferenceUnavailable", &[Finding::Digest])
    },
];

/// The files `digidoc-tool` signs, whose names a URI must escape.
const FILES: [(&str, &str); 3] = [
    ("contract.txt", "One file\n"),
    ("test file.txt", "space"),
    ("test%20file.txt", "literal"),
];
const SIGNED: &str = "digidoc.asice";
const TRUST_LIST: &str = "trust-list.xml";

/// One `digidoc-tool open` report of a container with one signature.
#[derive(Debug, PartialEq, Eq)]
struct Report {
    documents: BTreeSet<String>,
    findings: BTreeSet<Finding>,
}

/// Reads the documents and the signature's diagnostics of `output`, which
/// `digidoc-tool` printed before it exited with `code`.
fn report(output: &str, code: Option<i32>) -> Result<Report, String> {
    let Some(code) = code else {
        return Err(format!("ended by a signal after: {output}"));
    };
    let documents = output
        .lines()
        .filter_map(|line| line.strip_prefix("  Document ("))
        .filter_map(|line| Some(line.split_once("): ")?.1.rsplit_once(" (")?.0.to_owned()))
        .collect();
    // The one refusal the record knows; after any other nothing was compared.
    if code == 1
        && output.contains("\nFailed to parse container\n")
        && output.contains("CRC mismatch for '")
    {
        return Ok(Report {
            documents,
            findings: BTreeSet::from([Finding::Corrupt]),
        });
    }
    if output.matches("    Validation: ").count() != 1 {
        return Err(format!("not a report of one signature: {output}"));
    }
    // The verdict on the container comes after every check, and the exit code
    // repeats it. A run that ended earlier may lack findings it never printed.
    let accepted = match code {
        0 => true,
        1 => false,
        _ => return Err(format!("ended with {code}: {output}")),
    };
    let verdict = if accepted {
        "Container is valid"
    } else {
        "Container is invalid"
    };
    if !output.lines().any(|line| line == verdict) {
        return Err(format!("exit code {code} without its verdict: {output}"));
    }
    // The diagnostics run from their heading to the next empty line.
    let diagnostics: Vec<&str> = output
        .lines()
        .skip_while(|line| !line.starts_with("    Exception:"))
        .skip(1)
        .take_while(|line| !line.is_empty())
        .collect();
    if !accepted && diagnostics.is_empty() {
        return Err(format!("a failed validation without a reason: {output}"));
    }
    let mut findings = BTreeSet::new();
    let mut failed = false;
    for line in diagnostics {
        if line.contains("data and digest do not match") {
            findings.insert(Finding::Digest);
        } else if line.contains("Failed to locate file '") {
            findings.insert(Finding::Member);
        } else if line.contains("invalid URI type") {
            findings.insert(Finding::Refused);
        } else if line == "Failed to validate signature" {
            failed = true;
        } else if line.starts_with("Manifest datafile not listed in signature references") {
            findings.insert(Finding::Uncovered);
        } else if line == "Manifest references and signature references do not match" {
            findings.insert(Finding::Dangling);
        } else if !(line.starts_with("xmlSec")
            || line.starts_with("Failed to validate Reference '")
            // libdigidocpp accepts only timestamped signatures as valid; every
            // B-B signature carries this one.
            || line == "UnsignedProperties block 'UnsignedSignatureProperties' is missing.")
        {
            findings.insert(Finding::Other(line.to_owned()));
        }
    }
    // libxmlsec1 failed, and no Reference is the reason.
    let reference = [Finding::Digest, Finding::Member, Finding::Refused];
    if failed && !reference.iter().any(|cause| findings.contains(cause)) {
        findings.insert(Finding::Signature);
    }
    Ok(Report {
        documents,
        findings,
    })
}

/// The container files `ours` says were read, each with its bytes' SHA-256.
fn members(ours: &Value) -> BTreeMap<String, String> {
    ours["members"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, digest)| Some((name.clone(), digest.as_str()?.to_owned())))
        .collect()
}

/// [`FILES`], each with its bytes' SHA-256.
fn signed_files() -> BTreeMap<String, String> {
    FILES
        .iter()
        .map(|(name, content)| ((*name).to_owned(), super::digest(content.as_bytes())))
        .collect()
}

/// How xml-sec's outcome of `case` differs from the recorded one.
fn own_problems(case: &Case, ours: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    if ours["status"] != case.status {
        problems.push(format!(
            "xml-sec: {}, {} expected",
            ours["status"], case.status
        ));
    }
    // A valid signature also meets B-B, and no other one does.
    if ours["basic"] != (case.status == "valid") {
        problems.push(format!("xml-sec: XAdES-BASELINE-B is {}", ours["basic"]));
    }
    problems
}

/// How xml-sec's verdict on the container of [`FILES`] that libdigidocpp
/// signed differs from a valid signature over exactly those files. What the
/// container must hold is stated here and not taken from libdigidocpp.
fn verification_problems(ours: &Value) -> Vec<String> {
    let mut problems = own_problems(&case(SIGNED, "valid", &[]), ours);
    if members(ours) != signed_files() {
        problems.push(format!(
            "xml-sec read {:?}, {:?} were signed",
            members(ours),
            signed_files()
        ));
    }
    problems
}

/// How the outcomes of one container differ from the recorded ones.
fn problems(case: &Case, ours: &Value, theirs: &Report) -> Vec<String> {
    let mut problems = own_problems(case, ours);
    let expected: Vec<BTreeSet<Finding>> = std::iter::once(case.findings)
        .chain(case.unreleased)
        .map(|findings| findings.iter().cloned().collect())
        .collect();
    if !expected.contains(&theirs.findings) {
        let expected: Vec<String> = expected.iter().map(|set| format!("{set:?}")).collect();
        problems.push(format!(
            "libdigidocpp: {:?}, {} expected",
            theirs.findings,
            expected.join(" or ")
        ));
    }
    // Where both accept the container, both digested the same files.
    let read: BTreeSet<String> = members(ours).into_keys().collect();
    if case.status == "valid" && case.findings.is_empty() && read != theirs.documents {
        problems.push(format!(
            "xml-sec read {read:?}, the container holds {:?}",
            theirs.documents
        ));
    }
    problems
}

/// The probe's report of each container, in the order given.
fn reports(run: &Logged) -> Result<Vec<Value>, String> {
    String::from_utf8_lossy(&run.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).map_err(|error| format!("{line}: {error}")))
        .collect()
}

/// A container's bytes, held in this process: libdigidocpp's build and tool
/// can rewrite every file they find on disk, and not these.
struct Snapshot {
    bytes: Vec<u8>,
    sha256: String,
}

impl Snapshot {
    /// The file at `path` as it is now.
    fn of(path: &Path) -> Result<Self, String> {
        let bytes = super::read(path)?;
        let sha256 = super::digest(&bytes);
        Ok(Self { bytes, sha256 })
    }

    /// The file at `path`, which xml-sec's verdict `ours` must be about.
    fn judged(path: &Path, ours: &Value) -> Result<Self, String> {
        let snapshot = Self::of(path)?;
        snapshot
            .is_judged_by(ours)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Ok(snapshot)
    }

    /// Refuses a verdict `ours` of xml-sec on other bytes than these.
    fn is_judged_by(&self, ours: &Value) -> Result<(), String> {
        if ours["sha256"] == self.sha256.as_str() {
            Ok(())
        } else {
            Err(format!(
                "{} was read, xml-sec judged {}",
                self.sha256, ours["sha256"]
            ))
        }
    }

    /// Runs `open` on a copy named `name` in a new directory. Its report
    /// counts only when the copy still holds these bytes afterwards.
    fn opened<T>(
        &self,
        name: &str,
        open: impl FnOnce(&Path) -> Result<T, String>,
    ) -> Result<T, String> {
        let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
        let path = directory.path().join(name);
        super::write(&path, &self.bytes)?;
        let report = open(&path)?;
        if super::read(&path)? != self.bytes {
            return Err(format!("{name} changed while libdigidocpp read it"));
        }
        Ok(report)
    }
}

/// A container with xml-sec's verdict on it and the bytes that is about.
struct Judged<'a> {
    case: &'a Case,
    ours: &'a Value,
    snapshot: Snapshot,
}

/// What one container's comparison found, for the summary and the exit code.
struct Compared {
    container: &'static str,
    entry: Value,
    problems: Vec<String>,
}

/// Compares libdigidocpp's report of each container, which `open` takes from
/// the copy it is given, with xml-sec's. A container without a usable report
/// is a problem of that container alone: it hides neither the others nor the
/// other direction.
fn compare(
    judged: &[Judged<'_>],
    open: impl Fn(&str, &Path) -> Result<Report, String>,
) -> Vec<Compared> {
    let compare = |Judged {
                       case,
                       ours,
                       snapshot,
                   }: &Judged<'_>| {
        let container = case.container;
        let (findings, problems) = match snapshot.opened(container, |path| open(container, path)) {
            Ok(theirs) => (
                Value::from(format!("{:?}", theirs.findings)),
                problems(case, ours, &theirs),
            ),
            Err(error) => {
                let mut problems = own_problems(case, ours);
                problems.push(format!("no libdigidocpp report: {error}"));
                (Value::Null, problems)
            }
        };
        println!(
            "{container}: xml-sec {}, libdigidocpp {findings}",
            ours["status"]
        );
        Compared {
            container,
            entry: json!({
                "container": container,
                "xml-sec": ours,
                "libdigidocpp": { "sha256": snapshot.sha256, "findings": findings },
                "problems": problems,
            }),
            problems,
        }
    };
    judged.iter().map(compare).collect()
}

/// The other direction: libdigidocpp signs [`FILES`] into `signed` with
/// `create` and must accept, with `open`, a copy of the container it made.
/// `signed` then holds the bytes it accepted. xml-sec's verdict on it is [`verify`]'s, on a machine of its own.
fn reverse(
    signed: &Path,
    create: impl FnOnce(&Path) -> Result<(), String>,
    open: impl FnOnce(&Path) -> Result<Report, String>,
) -> Compared {
    let accepted = Report {
        documents: signed_files().into_keys().collect(),
        findings: BTreeSet::new(),
    };
    let mut sha256 = Value::Null;
    let theirs = create(signed)
        .and_then(|()| Snapshot::of(signed))
        .and_then(|snapshot| {
            sha256 = snapshot.sha256.as_str().into();
            let report = snapshot.opened(SIGNED, open);
            // The last run of the tool is over: what is handed on from here
            // are the bytes this report and digest are about.
            super::write(signed, &snapshot.bytes)?;
            report
        });
    let problems = match theirs {
        Ok(theirs) if theirs == accepted => Vec::new(),
        Ok(theirs) => vec![format!("{theirs:?}, {accepted:?} expected")],
        Err(error) => vec![error],
    };
    println!("{SIGNED}: libdigidocpp signed {sha256}, problems {problems:?}");
    Compared {
        container: SIGNED,
        entry: json!({ "container": SIGNED, "sha256": sha256, "problems": problems }),
        problems,
    }
}

/// The configuration file that keeps libdigidocpp's trusted lists in the
/// directory `lists` and off the network.
fn parameters(lists: &str) -> String {
    let lists = xml_sec::xml_input::lexical::escape_text(lists);
    format!(
        "<configuration><param name=\"tsl.autoupdate\" lock=\"true\">false</param>\
         <param name=\"tsl.onlineDigest\" lock=\"true\">false</param>\
         <param name=\"tsl.cache\" lock=\"true\">{lists}</param></configuration>"
    )
}

/// libdigidocpp's command-line tool and what each of its runs needs.
struct Digidoc {
    tool: PathBuf,
    /// Its configuration directory, which is also the working directory:
    /// macOS builds without a framework look the files up there.
    configuration: PathBuf,
}

impl Digidoc {
    /// Builds `digidoc-tool` from `source` into `results`.
    fn build(corpus: &Corpus, source: &Path, results: &Path) -> Result<Self, String> {
        let (build, etc) = (results.join("libdigidocpp"), results.join("etc"));
        let configuration = etc.join("digidocpp");
        let lists = configuration.join("tsl");
        std::fs::create_dir_all(&lists).map_err(|error| error.to_string())?;
        let mut sysconfdir = OsString::from("-DCMAKE_INSTALL_SYSCONFDIR=");
        sysconfdir.push(&etc);
        corpus.require(
            &line(&[
                &"cmake",
                &"-S",
                &source,
                &"-B",
                &build,
                &"-DCMAKE_BUILD_TYPE=Release",
                &"-DFRAMEWORK=NO",
                &"-DCMAKE_DISABLE_FIND_PACKAGE_SWIG=YES",
                &"-DCMAKE_DISABLE_FIND_PACKAGE_Boost=YES",
                &"-DCMAKE_DISABLE_FIND_PACKAGE_Doxygen=YES",
                &sysconfdir,
            ]),
            &results.join("libdigidocpp-configure"),
        )?;
        corpus.require(
            &line(&[
                &"cmake",
                &"--build",
                &build,
                &"--target",
                &"digidoc-tool",
                &"--parallel",
            ]),
            &results.join("libdigidocpp-build"),
        )?;
        // Locked parameters win over the user's own configuration file. With
        // updates off a list it cannot use fails instead of being downloaded.
        let lists = lists.to_str().ok_or("--results must be UTF-8")?;
        super::write(&configuration.join("digidocpp.conf"), parameters(lists))?;
        let schemas = configuration.join("schema");
        std::fs::create_dir_all(&schemas).map_err(|error| error.to_string())?;
        let from = source.join("etc/schema");
        let listing = std::fs::read_dir(&from)
            .map_err(|error| format!("read {}: {error}", from.display()))?;
        for entry in listing {
            let path = entry.map_err(|error| error.to_string())?.path();
            let name = path.file_name().ok_or("a schema file")?;
            std::fs::copy(&path, schemas.join(name))
                .map_err(|error| format!("copy {}: {error}", path.display()))?;
        }
        Ok(Self {
            tool: build.join("src/digidoc-tool"),
            configuration,
        })
    }

    /// Runs `digidoc-tool` with the probe's trusted list and `arguments`.
    fn run(&self, arguments: &[OsString], log: &Path) -> Result<Logged, String> {
        let mut args = vec![self.tool.clone().into_os_string()];
        let (action, rest) = arguments.split_first().ok_or("an action")?;
        args.push(action.clone());
        args.extend(line(&[
            &"--nocolor",
            &format!("--tslurl=https://example.org/{TRUST_LIST}"),
            &"--tslcert=signer.pem",
        ]));
        args.extend_from_slice(rest);
        // The loader searches this variable before the directory of the
        // libxmlsec1 the tool was linked with, so a value set for another
        // build of it is cleared; empty names no directory (ld.so(8)).
        let environment = [("LD_LIBRARY_PATH".to_owned(), String::new())];
        process::run(&args, log, &self.configuration, &environment, DEADLINE)
    }

    /// Its report of the container at `path`.
    fn open(&self, path: &Path, log: &Path) -> Result<Report, String> {
        // It exits with 1 for a container it does not accept, a B-B one
        // included, so `report` judges the code.
        let run = self.run(&line(&[&"open", &"--loglevel=0", &path]), log)?;
        report(&String::from_utf8_lossy(&run.stdout), run.code)
            .map_err(|error| format!("{error}; inspect {}", log.display()))
    }

    /// Signs [`FILES`] into `container` with the key of the PKCS#12 `store`.
    fn create(&self, store: &Path, results: &Path, container: &Path) -> Result<(), String> {
        let files = results.join("files");
        std::fs::create_dir_all(&files).map_err(|error| error.to_string())?;
        let mut arguments = line(&[&"create", &"--loglevel=0"]);
        for (name, content) in FILES {
            super::write(&files.join(name), content)?;
            let mut file = OsString::from("--file=");
            file.push(files.join(name));
            arguments.push(file);
            arguments.push("--mime=text/plain".into());
        }
        let mut pkcs12 = OsString::from("--pkcs12=");
        pkcs12.push(store);
        arguments.push(pkcs12);
        arguments.extend(line(&[
            &format!("--pin={STORE_PASSWORD}"),
            &"--profile=BES",
            &"--XAdESEN",
            &"--sha256",
            // Its own validation demands a timestamp; `open` reports the rest.
            &"--dontValidate",
            &container,
        ]));
        let log = results.join("libdigidocpp-create");
        if self.run(&arguments, &log)?.success() {
            Ok(())
        } else {
            Err(format!(
                "digidoc-tool signed no container; inspect {}",
                log.display()
            ))
        }
    }
}

fn execute(corpus: &Corpus, results: &Path, source: &Path) -> Result<(), String> {
    if results.exists() {
        return Err(format!("results directory exists: {}", results.display()));
    }
    let containers = results.join("containers");
    std::fs::create_dir_all(&containers).map_err(|error| error.to_string())?;
    let fixtures = corpus
        .root
        .join("crates/xml-sec-xades/tests/fixtures/creation");
    // xml-sec's outcomes and the bytes they are about are read into this
    // process before any of libdigidocpp runs, its CMake files included, so
    // nothing it changes on disk can alter either.
    let probe = corpus.build_example(
        "asic_probe",
        &["produce"],
        Build::Dev,
        &results.join("asic-probe-build"),
    )?;
    let created = reports(&corpus.require(
        &line(&[&probe, &"create", &fixtures, &containers]),
        &results.join("xml-sec-create"),
    )?)?;
    if created.len() != CASES.len() {
        return Err(format!(
            "asic_probe reports {} containers, {} expected",
            created.len(),
            CASES.len()
        ));
    }
    let mut judged = Vec::with_capacity(CASES.len());
    for case in &CASES {
        let ours = created
            .iter()
            .find(|ours| ours["container"] == case.container)
            .ok_or_else(|| format!("no xml-sec report of {}", case.container))?;
        let snapshot = Snapshot::judged(&containers.join(case.container), ours)?;
        judged.push(Judged {
            case,
            ours,
            snapshot,
        });
    }
    let trusted_list = super::read(&containers.join(TRUST_LIST))?;

    let digidoc = Digidoc::build(corpus, source, results)?;
    let store = signer_store(corpus, &fixtures, &digidoc.configuration)?;
    super::write(
        &digidoc.configuration.join("tsl").join(TRUST_LIST),
        trusted_list,
    )?;
    // The versions of libdigidocpp and of the libraries it runs with.
    let version = digidoc.run(&line(&[&"version"]), &results.join("libdigidocpp-version"))?;
    let version = String::from_utf8_lossy(&version.stdout).into_owned();
    print!("{version}");

    let open = |container: &str, path: &Path| {
        digidoc.open(path, &results.join(format!("{container}-open")))
    };
    let compared = compare(&judged, open);
    let signed = reverse(
        &containers.join(SIGNED),
        |container| digidoc.create(&store, results, container),
        |path| open(SIGNED, path),
    );
    let entries: Vec<&Value> = compared.iter().map(|one| &one.entry).collect();
    super::write_json(
        &results.join("summary.json"),
        &json!({
            "libdigidocpp": version.lines().collect::<Vec<_>>(),
            "containers": entries,
            "signed": signed.entry,
        }),
    )?;
    let failed: Vec<String> = compared
        .iter()
        .chain([&signed])
        .filter(|one| !one.problems.is_empty())
        .map(|one| format!("{}: {}", one.container, one.problems.join("; ")))
        .collect();
    if !failed.is_empty() {
        return Err(format!(
            "outcomes differ from the recorded ones:\n{}",
            failed.join("\n")
        ));
    }
    println!(
        "libdigidocpp: {} containers agree with the record, reports saved to {}",
        compared.len(),
        results.display()
    );
    Ok(())
}

/// What `judge`, which takes xml-sec's verdict on `container`, found. Without
/// a verdict the reason is the problem, so the summary names it as well.
fn verification(container: &Path, judge: impl FnOnce() -> Result<Value, String>) -> Compared {
    let mut sha256 = Value::Null;
    let verdict = Snapshot::of(container).and_then(|snapshot| {
        sha256 = snapshot.sha256.as_str().into();
        // The probe reads the file by itself, later: its verdict must be on
        // the bytes the summary names.
        judge().map(|ours| (snapshot.is_judged_by(&ours).err(), ours))
    });
    let (ours, problems) = match verdict {
        Ok((other_bytes, ours)) => {
            let mut problems = verification_problems(&ours);
            problems.extend(other_bytes);
            (ours, problems)
        }
        Err(error) => (Value::Null, vec![format!("no xml-sec verdict: {error}")]),
    };
    Compared {
        container: SIGNED,
        entry: json!({
            "container": container.display().to_string(),
            "sha256": sha256,
            "xml-sec": ours,
            "problems": problems,
        }),
        problems,
    }
}

/// The report of xml-sec's probe, built here, on `container`.
fn probe_verdict(corpus: &Corpus, results: &Path, container: &Path) -> Result<Value, String> {
    let probe = corpus.build_example(
        "asic_probe",
        &["produce"],
        Build::Dev,
        &results.join("asic-probe-build"),
    )?;
    let fixtures = corpus
        .root
        .join("crates/xml-sec-xades/tests/fixtures/creation");
    let mut verdicts = reports(&corpus.require(
        &line(&[&probe, &"verify", &fixtures, &container]),
        &results.join("xml-sec-verify"),
    )?)?;
    match (verdicts.pop(), verdicts.len()) {
        (Some(ours), 0) => Ok(ours),
        (last, others) => Err(format!(
            "{} xml-sec reports of one container",
            others + usize::from(last.is_some())
        )),
    }
}

/// xml-sec's verdict on `container`, which libdigidocpp signed over [`FILES`].
fn verify(corpus: &Corpus, results: &Path, container: &Path) -> Result<(), String> {
    if results.exists() {
        return Err(format!("results directory exists: {}", results.display()));
    }
    std::fs::create_dir_all(results).map_err(|error| error.to_string())?;
    let Compared {
        entry, problems, ..
    } = verification(container, || probe_verdict(corpus, results, container));
    super::write_json(&results.join("summary.json"), &entry)?;
    if !problems.is_empty() {
        return Err(format!("{}: {}", container.display(), problems.join("; ")));
    }
    println!(
        "{} {}: xml-sec accepts it",
        container.display(),
        entry["sha256"]
    );
    Ok(())
}

pub(crate) fn run_verify(corpus: &Corpus, args: &[String]) -> Result<(), crate::repo::Failure> {
    let default = corpus.root.join("target/xades-asic-verify-results");
    let (container, results) = match args {
        [container] => (container, default),
        [container, option, results] if option == "--results" => (container, absolute(results)?),
        _ => return Err("usage: xades asic-verify CONTAINER [--results DIR]".into()),
    };
    Ok(verify(corpus, &results, &absolute(container)?)?)
}

pub(crate) fn run(corpus: &Corpus, args: &[String]) -> Result<(), crate::repo::Failure> {
    let mut results = corpus.root.join("target/xades-asic-results");
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--results" => results = absolute(args.next().ok_or("--results needs a directory")?)?,
            _ => return Err("usage: xades asic [--results DIR]".into()),
        }
    }
    let source = std::env::var_os("LIBDIGIDOCPP_SOURCE_DIR")
        .filter(|source| !source.is_empty())
        .ok_or("LIBDIGIDOCPP_SOURCE_DIR must name a checkout of libdigidocpp")?;
    Ok(execute(corpus, &results, Path::new(&source))?)
}
