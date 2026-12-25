//! `xades dss [--results DIR] [--summarize]`: builds a local EU DSS probe
//! against the current DSS release and keeps its independent profile reports.
//! Maven downloads public build dependencies; validation reads only local
//! corpus inputs.

use super::{Corpus, absolute, line, read, write_json, xml};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// The version list of DSS's `XAdES` module.
const DSS_METADATA: &str = "eu/europa/ec/joinup/sd-dss/dss-xades/maven-metadata.xml";
/// The version list of the Maven distribution.
const MAVEN_METADATA: &str = "org/apache/maven/apache-maven/maven-metadata.xml";
/// The version list of the logging binding DSS's reports go through.
const SLF4J_METADATA: &str = "org/slf4j/slf4j-simple/maven-metadata.xml";
/// The version list of the plugin that writes the classpath and the
/// dependency tree. No lifecycle phase binds it, so its version is resolved
/// here and named in each call, as the others are.
const DEPENDENCY_PLUGIN_METADATA: &str =
    "org/apache/maven/plugins/maven-dependency-plugin/maven-metadata.xml";
/// The Maven line the build runs on.
const MAVEN_MAJOR: u64 = 3;

/// Where a run downloads Maven artifacts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    /// Maven Central, which publishes the releases. It can refuse a shared CI
    /// address with 429 for longer than a run can wait.
    Central,
    /// Google's mirror of Maven Central, for a run Central refuses.
    /// <https://storage-download.googleapis.com/maven-central/index.html>
    /// It is trusted as Central is, by decision: it may supply Maven, its
    /// plugins and the DSS JARs, all of them code this run executes. No step
    /// tells afterwards which of the two an artifact came from, or needs to.
    Mirror,
}

impl Origin {
    /// The repository URL artifact paths are resolved under.
    const fn base(self) -> &'static str {
        match self {
            Self::Central => "https://repo.maven.apache.org/maven2/",
            Self::Mirror => "https://maven-central.storage-download.googleapis.com/maven2/",
        }
    }

    /// The log `name` of a download from here: each origin keeps its own, so
    /// Central's refusal stays readable beside the mirror's answer.
    fn log(self, logs: &Path, name: &str) -> PathBuf {
        match self {
            Self::Central => logs.join(name),
            Self::Mirror => logs.join(format!("{name}-mirror")),
        }
    }
}

/// Why an attempt against an origin failed.
#[derive(Debug)]
enum Failure {
    /// The origin did not deliver what it was asked for.
    Transfer(String),
    /// Anything another origin cannot answer: a missing artifact, a
    /// compilation error, a command that did not run.
    Other(String),
}

impl Failure {
    fn into_message(self) -> String {
        match self {
            Self::Transfer(message) | Self::Other(message) => message,
        }
    }
}

/// Runs `attempt` against `origin`. When a transfer from Maven Central fails
/// it, the mirror serves it and, through `origin`, the rest of the run; any
/// other failure ends it.
fn from_either_origin<T>(
    origin: &mut Origin,
    mut attempt: impl FnMut(Origin) -> Result<T, Failure>,
) -> Result<T, String> {
    match (*origin, attempt(*origin)) {
        (Origin::Central, Err(Failure::Transfer(refused))) => {
            eprintln!("Maven Central: {refused}; continuing with its mirror");
            *origin = Origin::Mirror;
            attempt(Origin::Mirror)
                .map_err(|error| format!("{refused}; mirror: {}", error.into_message()))
        }
        (_, result) => result.map_err(Failure::into_message),
    }
}

/// The DSS, Maven, slf4j and dependency-plugin releases one run builds
/// against, resolved when it starts: nothing in the repository fixes any of
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Release {
    pub(crate) origin: Origin,
    pub(crate) dss: String,
    pub(crate) maven: String,
    pub(crate) slf4j: String,
    pub(crate) dependency_plugin: String,
}

impl Release {
    /// The versions as the run records them.
    pub(crate) fn json(&self) -> Value {
        json!({
            "dss": self.dss,
            "maven": self.maven,
            "slf4j": self.slf4j,
            "maven-dependency-plugin": self.dependency_plugin,
        })
    }

    /// The dependency plugin's `goal`, at the resolved version.
    fn dependency(&self, goal: &str) -> String {
        format!(
            "org.apache.maven.plugins:maven-dependency-plugin:{}:{goal}",
            self.dependency_plugin
        )
    }
}

/// The highest release a Maven `metadata` document lists, among those of the
/// major version `major` when one is named: a version whose every
/// dot-separated part is a number. A pre-release (`6.5.RC1`, `4.0.0-rc-7`,
/// `3.0-alpha-2`) is not a release.
pub(crate) fn newest_release_of(metadata: &str, major: Option<u64>) -> Result<String, String> {
    let document = xml::parse(metadata, "Maven metadata")?;
    let parts = |version: &str| -> Option<Vec<u64>> {
        version.split('.').map(|part| part.parse().ok()).collect()
    };
    xml::below(document.root_element(), "version", None)
        .filter_map(|node| {
            let version = node.text()?.trim();
            Some((parts(version)?, version.to_owned()))
        })
        .filter(|(parts, _)| major.is_none_or(|major| parts.first() == Some(&major)))
        .max()
        .map(|(_, version)| version)
        .ok_or_else(|| "Maven metadata lists no release".to_owned())
}

/// The cases DSS validates. The deliberate external-URI fixtures are never
/// given to another validator.
pub(crate) const CASES: [&str; 9] = [
    "enveloped-control",
    "filter2-subtract",
    "filter2-sequence",
    "c14n11-reference",
    "c14n11-signedinfo",
    "empty-result",
    "baseline-wrong-target",
    "baseline-untyped-signed-properties",
    "baseline-certificate-digest-mismatch",
];

/// The Maven distributions and their repository, outside the corpus.
pub(crate) fn tools(corpus: &Corpus) -> PathBuf {
    corpus.root.join(".tools/xades-dss")
}

/// The `mvn` of the Maven release `version`.
pub(crate) fn maven(corpus: &Corpus, version: &str) -> PathBuf {
    tools(corpus).join(format!("apache-maven-{version}/bin/mvn"))
}

/// `curl` arguments that fetch the artifact `path` of `origin` into `output`.
/// Maven Central answers shared CI addresses with 429 under load, often
/// without Retry-After, and its CDN at times answers 404 for a file it serves
/// a moment later, which curl's transient-error retries skip: every error is
/// retried with backoff. Central gets 63 seconds of it, because its 429
/// answers can outlast even 511 seconds and the mirror stands by; the mirror,
/// the last resort, gets 511. curl admits no retry after the ceiling, though
/// an admitted one still sleeps its backoff, at most 256 seconds, and each
/// attempt, connection included, ends within two minutes: a call ends within
/// 896 seconds, inside the fifteen minutes any logged command gets. A retry
/// rewrites `output` from its start.
pub(crate) fn fetch(origin: Origin, path: &str, output: &Path) -> Vec<std::ffi::OsString> {
    let (retries, ceiling) = match origin {
        Origin::Central => ("6", "120"),
        Origin::Mirror => ("9", "520"),
    };
    curl(
        &format!("{}{path}", origin.base()),
        retries,
        ceiling,
        output,
    )
}

/// `curl` arguments that fetch `url` into `output`, retrying any error up to
/// `retries` times within `ceiling` seconds, and print the HTTP status.
/// HTTP/1.1, because over HTTP/2 some builds of curl exit with the 56 of a
/// broken connection when they cannot write `output`; over HTTP/1.1 that is
/// 23.
fn curl(url: &str, retries: &str, ceiling: &str, output: &Path) -> Vec<std::ffi::OsString> {
    line(&[
        &"curl",
        &"--http1.1",
        &"--fail",
        &"--silent",
        &"--show-error",
        &"--connect-timeout",
        &"30",
        &"--max-time",
        &"120",
        &"--retry",
        &retries,
        &"--retry-all-errors",
        &"--retry-max-time",
        &ceiling,
        &"--write-out",
        &"%{http_code}",
        &"--output",
        &output,
        &url,
    ])
}

/// Downloads the artifact `path` into `output`, logged in `logs` as `name`,
/// from `origin` or the mirror behind it.
fn download(
    corpus: &Corpus,
    origin: &mut Origin,
    path: &str,
    output: &Path,
    logs: &Path,
    name: &str,
) -> Result<(), String> {
    from_either_origin(origin, |origin| {
        transfer(
            corpus,
            &fetch(origin, path, output),
            &origin.log(logs, name),
        )
    })
}

/// Runs the `curl` command `fetch`, logged in `log`, and tells why it failed.
fn transfer(corpus: &Corpus, fetch: &[std::ffi::OsString], log: &Path) -> Result<(), Failure> {
    let run = corpus.command(fetch, log).map_err(Failure::Other)?;
    if run.success() {
        return Ok(());
    }
    let failed = format!("download failed: inspect {}", log.display());
    Err(if undelivered(&run) {
        Failure::Transfer(failed)
    } else {
        Failure::Other(failed)
    })
}

/// Whether the origin is why the `curl` command `run` failed: it refused the
/// request, was out of reach or broke the transfer off. An artifact it lacks
/// and a fault of this machine are failures another origin cannot answer.
fn undelivered(run: &super::process::Logged) -> bool {
    // The status and the exit code belong to the last attempt; the messages
    // cover every attempt and differ between versions of curl, so they decide
    // nothing. The status is `000` without an answer.
    match String::from_utf8_lossy(&run.stdout).trim() {
        "404" | "410" => false,
        // 403 included: it refuses this address, as 429 does, and says nothing
        // about the artifact. A network that forbids the mirror too refuses
        // the request there, and the run ends.
        status if status.starts_with(['4', '5']) => true,
        // Every exit code an HTTP/1.1 download over TLS can owe to the other
        // side: an answer that is not HTTP (1) or not parseable (8), name
        // resolution, connection, partial file, timeout, TLS handshake, empty
        // reply, send, receive, transfer encoding. A full disk or a missing
        // directory (23) is a fault of this machine, and a certificate it does
        // not trust (60) is no reason to go elsewhere: both end the run.
        _ => matches!(
            run.code,
            Some(1 | 6 | 7 | 8 | 18 | 28 | 35 | 52 | 55 | 56 | 61)
        ),
    }
}

/// The current DSS, Maven 3, slf4j and dependency-plugin releases, their
/// version lists read into `logs`, and the origin that answered.
pub(crate) fn resolve(corpus: &Corpus, logs: &Path) -> Result<Release, String> {
    let mut origin = Origin::Central;
    let mut newest = |path: &str, name: &str, major: Option<u64>| -> Result<String, String> {
        let file = logs.join(format!("{name}-metadata.xml"));
        let log = format!("{name}-metadata");
        download(corpus, &mut origin, path, &file, logs, &log)?;
        newest_release_of(&xml::read(&file)?, major)
    };
    let dss = newest(DSS_METADATA, "dss", None)?;
    let maven = newest(MAVEN_METADATA, "maven", Some(MAVEN_MAJOR))?;
    let slf4j = newest(SLF4J_METADATA, "slf4j", None)?;
    let dependency_plugin = newest(DEPENDENCY_PLUGIN_METADATA, "maven-dependency-plugin", None)?;
    Ok(Release {
        origin,
        dss,
        maven,
        slf4j,
        dependency_plugin,
    })
}

/// A completed probe build: the release it resolved and the classpath its
/// own dependency resolution wrote, so the run launches with the JARs it
/// reports, whatever another run in the checkout resolved since.
pub(crate) struct Built {
    pub(crate) release: Release,
    pub(crate) classpath: String,
}

/// What a DSS report shows about `XAdES` profile binding. EN 319 102-1 V1.4.1
/// §§5.2.2, 5.2.3.4: base-format FC does not attest `XAdES` profile
/// conformance, and ISC must match the actual signer.
/// <https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf>
pub(crate) fn profile_binding(name: &str, row: &Map<String, Value>) -> Option<Value> {
    let verdict = |ok: bool| if ok { "verified" } else { "failed" };
    let row = |field: &str| row.get(field).unwrap_or(&Value::Null);
    match name {
        "baseline-wrong-target" => Some(json!({
            "status": "not run or blocked",
            "reason": "FC and format labels do not attest Target binding; see dss-investigation",
        })),
        "baseline-certificate-digest-mismatch" => {
            let refused = row("conclusions")["ISC"] == "INDETERMINATE"
                && row("subindications")["ISC"] == "NO_SIGNING_CERTIFICATE_FOUND";
            Some(json!({
                "status": verdict(refused),
                "reason": "root-only CertDigest must not identify the leaf signing certificate",
            }))
        }
        "baseline-untyped-signed-properties" => Some(json!({
            "status": verdict(*row("reported_format") == "XAdES-BES"),
            "reason": "format classification only; not full profile validation",
        })),
        _ => None,
    }
}

fn optional(text: Option<String>) -> Value {
    text.map_or(Value::Null, Value::from)
}

/// The conclusions DSS reached for one case.
fn summary_row(logs: &Path, name: &str) -> Result<Value, String> {
    let folder = logs.join(name);
    let simple_text = xml::read(&folder.join("simple.xml"))?;
    let diagnostic_text = xml::read(&folder.join("diagnostic.xml"))?;
    let detailed_text = xml::read(&folder.join("detailed.xml"))?;
    let simple_document = xml::parse(&simple_text, "simple report")?;
    let diagnostic_document = xml::parse(&diagnostic_text, "diagnostic report")?;
    let detailed_document = xml::parse(&detailed_text, "detailed report")?;
    let simple = xml::child(simple_document.root_element(), "Signature")
        .ok_or("simple report without a Signature")?;
    let signature = xml::find(
        diagnostic_document.root_element(),
        "Signatures",
        "Signature",
    )
    .ok_or("diagnostic report without a Signature")?;
    let blocks = xml::signature_blocks(detailed_document.root_element())
        .ok_or("detailed report without signature building blocks")?;
    let matchers: Vec<Value> = xml::elements(signature)
        .filter(|node| node.tag_name().name() == "DigestMatchers")
        .flat_map(xml::elements)
        .filter(|node| node.tag_name().name() == "DigestMatcher")
        .map(|matcher| {
            json!({
                "uri": matcher.attribute("uri"),
                "found": optional(xml::text_at(matcher, &["DataFound"])),
                "intact": optional(xml::text_at(matcher, &["DataIntact"])),
            })
        })
        .collect();
    let mut row = Map::new();
    row.insert("name".into(), name.into());
    row.insert(
        "reported_format".into(),
        simple.attribute("SignatureFormat").into(),
    );
    row.insert(
        "indication".into(),
        optional(xml::text_at(simple, &["Indication"])),
    );
    row.insert(
        "subindication".into(),
        optional(xml::text_at(simple, &["SubIndication"])),
    );
    row.insert(
        "signature_intact".into(),
        optional(xml::text_at(
            signature,
            &["BasicSignature", "SignatureIntact"],
        )),
    );
    let intact = row["signature_intact"] == "true"
        && matchers.len() == 2
        && matchers.iter().all(|matcher| matcher["intact"] == "true");
    row.insert("digest_matchers".into(), Value::Array(matchers));
    row.insert(
        "conclusions".into(),
        Value::Object(xml::conclusions(blocks, "Indication")),
    );
    row.insert(
        "subindications".into(),
        Value::Object(xml::conclusions(blocks, "SubIndication")),
    );
    row.insert(
        "crypto_status".into(),
        if intact { "verified" } else { "failed" }.into(),
    );
    if let Some(observation) = profile_binding(name, &row) {
        row.insert("profile_binding".into(), observation);
    }
    Ok(Value::Object(row))
}

/// Reads the retained reports of every case into `summary.json`.
pub(crate) fn summarize(logs: &Path) -> Result<Vec<Value>, String> {
    let summary = CASES
        .iter()
        .map(|name| summary_row(logs, name))
        .collect::<Result<Vec<Value>, String>>()?;
    write_json(&logs.join("summary.json"), &Value::Array(summary.clone()))?;
    Ok(summary)
}

/// Downloads and checks the Maven distribution of `release` once.
///
/// The SHA-512 catches a damaged download. It is no evidence of the origin and
/// need not be: [`Origin::Mirror`] is trusted as Central is, so the archive and
/// the sum may both come from it, and a Maven it served stays in use once
/// Central answers again, as the plugins and JARs in the local repository do.
fn bootstrap(corpus: &Corpus, release: &mut Release, logs: &Path) -> Result<(), String> {
    use sha2::Digest as _;
    let tools = tools(corpus);
    let archive = tools.join("maven.tar.gz");
    let path = format!(
        "org/apache/maven/apache-maven/{0}/apache-maven-{0}-bin.tar.gz",
        release.maven
    );
    let origin = &mut release.origin;
    download(corpus, origin, &path, &archive, logs, "download")?;
    // The checksum goes to a file, not captured stdout, so a retry replaces it.
    let checksum = tools.join("maven.tar.gz.sha512");
    let path = format!("{path}.sha512");
    download(corpus, origin, &path, &checksum, logs, "download-sha512")?;
    let published = read(&checksum)?;
    let published = String::from_utf8_lossy(&published);
    let expected = published.split_whitespace().next().unwrap_or_default();
    if super::hex(&sha2::Sha512::digest(read(&archive)?)) != expected {
        return Err("Maven distribution SHA-512 mismatch".into());
    }
    let file = std::fs::File::open(&archive).map_err(|error| error.to_string())?;
    // Unpacking refuses entries that would land outside `tools`.
    tar::Archive::new(flate2::read::GzDecoder::new(file))
        .unpack(&tools)
        .map_err(|error| format!("unpack Maven: {error}"))
}

/// Builds the probes against the current DSS release with the current Maven,
/// bootstrapping that Maven once, and records both versions and the resolved
/// classpath in `logs`.
pub(crate) fn build(corpus: &Corpus, logs: &Path) -> Result<Built, String> {
    let tools = tools(corpus);
    std::fs::create_dir_all(&tools).map_err(|error| error.to_string())?;
    std::fs::create_dir_all(logs).map_err(|error| error.to_string())?;
    let mut release = resolve(corpus, logs)?;
    let mvn = maven(corpus, &release.maven);
    if !mvn.exists() {
        bootstrap(corpus, &mut release, logs)?;
    }
    // Build output stays under target, so the repository's cargo clean removes it.
    let resolved = logs.join("classpath.txt");
    let goals = line(&[
        &"compile",
        &release.dependency("build-classpath"),
        &format!("-Dmdep.outputFile={}", resolved.display()),
    ]);
    run_maven(corpus, &mut release, &goals, logs, "build")?;
    corpus.require(&line(&[&mvn, &"-v"]), &logs.join("versions"))?;
    let goals = line(&[
        &release.dependency("tree"),
        &"-DoutputType=json",
        &format!("-DoutputFile={}", logs.join("dependencies.json").display()),
    ]);
    run_maven(corpus, &mut release, &goals, logs, "dependencies")?;
    write_json(&logs.join("versions.json"), &release.json())?;
    let classpath = format!(
        "{}:{}",
        corpus.root.join("target/xades-dss/classes").display(),
        xml::read(&resolved)?.trim()
    );
    Ok(Built { release, classpath })
}

/// Runs `goals` with the Maven of `release` over the probe project, logged in
/// `logs` as `name`. Any goal may download what it needs, so each can meet a
/// refusal of Maven Central and moves the run to the mirror then; a goal that
/// fails for another reason, a compilation error or an artifact Central does
/// not have, fails the run.
fn run_maven(
    corpus: &Corpus,
    release: &mut Release,
    goals: &[std::ffi::OsString],
    logs: &Path,
    name: &str,
) -> Result<(), String> {
    let mut origin = release.origin;
    from_either_origin(&mut origin, |origin| {
        release.origin = origin;
        let mut command = probe_maven(corpus, release);
        command.extend_from_slice(goals);
        let log = origin.log(logs, name);
        let run = corpus.command(&command, &log).map_err(Failure::Other)?;
        if run.success() {
            return Ok(());
        }
        let failed = format!("Maven failed: inspect {}", log.display());
        // Maven exits with 1 for every failure. It words a failed transfer as
        // `from/to id (URL)` and an artifact the repository lacks as
        // `in id (URL)`; its warnings name the URL too, but the run goes on.
        // A full disk is a `FileSystemException` with the local path and no
        // repository, so it is not taken for a refusal.
        let transfer = format!("from/to central ({}", origin.base().trim_end_matches('/'));
        let refused = String::from_utf8_lossy(&run.stdout)
            .lines()
            .any(|line| line.starts_with("[ERROR]") && line.contains(&transfer));
        Err(if refused {
            Failure::Transfer(failed)
        } else {
            Failure::Other(failed)
        })
    })
}

/// Unpacks the files `names` of DSS's own `XAdES` validation test resources
/// from the test JAR of `release` into `directory`, under `validation/`,
/// beside the log. They come from the Maven release the probes were built
/// against, which Maven Central publishes with its test JAR, possibly before
/// the source tag of the same release.
pub(crate) fn unpack_validation_resources(
    corpus: &Corpus,
    release: &mut Release,
    names: &[&str],
    directory: &Path,
) -> Result<(), String> {
    let goals = unpack_arguments(release, names, directory);
    run_maven(corpus, release, &goals, directory, "unpack")
}

/// The dependency plugin's goal and parameters that unpack `names` of the
/// test JAR of `release` into `directory`.
fn unpack_arguments(
    release: &Release,
    names: &[&str],
    directory: &Path,
) -> Vec<std::ffi::OsString> {
    let includes = names
        .iter()
        .map(|name| format!("validation/{name}"))
        .collect::<Vec<_>>()
        .join(",");
    line(&[
        &release.dependency("unpack"),
        &format!(
            "-Dartifact=eu.europa.ec.joinup.sd-dss:dss-xades:{}:jar:tests",
            release.dss
        ),
        &format!("-DoutputDirectory={}", directory.display()),
        &format!("-Dmdep.unpack.includes={includes}"),
        // The plugin's unpack marker lives beside the probe project and is
        // keyed on the artifact and the includes, not on the destination: a
        // run into another results directory would find it and unpack nothing.
        &"-Dmdep.overWriteReleases=true",
    ])
}

/// The Maven of `release` over the probe project, with its local repository,
/// the origin it downloads from and the DSS and slf4j releases it builds
/// against.
fn probe_maven(corpus: &Corpus, release: &Release) -> Vec<std::ffi::OsString> {
    let project = corpus.package().join("dss");
    line(&[
        &maven(corpus, &release.maven),
        &"-B",
        // The address of the project's own `central` repository. A settings
        // file would replace the installation's, and a mirror in it would win
        // over a user's mirror of every repository. The id stays `central` for
        // the mirror too, or a user's mirror of `central` would not replace it.
        // Credentials the settings hold for `central` do not follow: Maven
        // 3.10 binds them to the origin https://repo.maven.apache.org and,
        // unless the settings themselves name another, sends them nowhere
        // else, even to an address that answers 401.
        &format!("-Dcentral.url={}", release.origin.base()),
        &"-f",
        &project.join("pom.xml"),
        &format!(
            "-Dmaven.repo.local={}",
            tools(corpus).join("repository").display()
        ),
        &format!("-Ddss.version={}", release.dss),
        &format!("-Dslf4j.version={}", release.slf4j),
    ])
}

/// Checks with the Maven of `release` that a user's mirror of every repository
/// stays in force whichever origin the run downloads from. Neither the mirror
/// nor the local repository holds anything, so Maven must fail, having asked
/// that mirror and neither origin. The settings and `MAVEN_ARGS` of this
/// machine play no part: what is checked is the command of the run.
fn check_user_mirror(corpus: &Corpus, release: &Release, logs: &Path) -> Result<(), String> {
    /// A path that cannot exist, since `/dev/null` is no directory.
    const MIRROR: &str = "file:///dev/null/user-mirror";
    let directory = logs.join("user-mirror");
    std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let write = |name: &str, text: &str| -> Result<PathBuf, String> {
        let file = directory.join(name);
        std::fs::write(&file, text).map_err(|error| error.to_string())?;
        Ok(file)
    };
    let installation = write("installation-settings.xml", "<settings/>")?;
    let user = write(
        "user-settings.xml",
        &format!(
            "<settings><mirrors><mirror><id>user-mirror</id><url>{MIRROR}</url>\
             <mirrorOf>*</mirrorOf></mirror></mirrors></settings>"
        ),
    )?;
    for origin in [Origin::Central, Origin::Mirror] {
        let release = Release {
            origin,
            ..release.clone()
        };
        let mut command = probe_maven(corpus, &release);
        let repository = directory.join(format!("{origin:?}-repository"));
        command.extend(line(&[
            &"-gs",
            &installation,
            &"-s",
            &user,
            // Replaces the filled repository named before it.
            &format!("-Dmaven.repo.local={}", repository.display()),
            &release.dependency("tree"),
        ]));
        let log = directory.join(format!("{origin:?}"));
        let run = super::process::run(
            &command,
            &log,
            &corpus.root,
            &[("MAVEN_ARGS".into(), String::new())],
            super::process::DEADLINE,
        )?;
        let output = String::from_utf8_lossy(&run.stdout);
        let asked = |url: &str| output.contains(url.trim_end_matches('/'));
        if run.success()
            // The error names the repository, which the progress of a download
            // does only when it is shown.
            || !output.contains(&format!("in user-mirror ({MIRROR})"))
            || asked(Origin::Central.base())
            || asked(Origin::Mirror.base())
        {
            return Err(format!(
                "Maven did not keep to the user's mirror: inspect {}",
                log.display()
            ));
        }
    }
    Ok(())
}

/// The command that runs the DSS probe `class` on `classpath` with
/// `arguments`.
pub(crate) fn java(
    classpath: &str,
    class: &str,
    arguments: &[&dyn AsRef<std::ffi::OsStr>],
) -> Vec<std::ffi::OsString> {
    let mut command = line(&[&"java", &"-cp", &classpath, &class]);
    command.extend(
        arguments
            .iter()
            .map(|argument| argument.as_ref().to_owned()),
    );
    command
}

/// Builds the probe and validates every case with DSS.
pub(crate) fn execute(corpus: &Corpus, logs: &Path) -> Result<(), String> {
    if logs.exists() {
        return Err("results already exist; select a fresh --results directory".into());
    }
    let Built { release, classpath } = build(corpus, logs)?;
    check_user_mirror(corpus, &release, logs)?;
    let package = corpus.package();
    let cases: Value = serde_json::from_str(&xml::read(&package.join("cases.json"))?)
        .map_err(|error| error.to_string())?;
    for name in CASES {
        let file = cases
            .as_array()
            .into_iter()
            .flatten()
            .find(|case| case["name"] == name)
            .and_then(|case| case["file"].as_str())
            .ok_or_else(|| format!("no corpus case {name}"))?;
        let probe = java(
            &classpath,
            "Probe",
            &[
                &package.join(file),
                &package.join("fixtures/baseline/root.der"),
                &logs.join(name),
            ],
        );
        corpus.require(&probe, &logs.join(format!("{name}-run")))?;
    }
    if summarize(logs)?
        .iter()
        .any(|row| row["crypto_status"] != "verified")
    {
        return Err("DSS cryptographic control failed; inspect retained reports".into());
    }
    println!(
        "EU DSS {}: {} local profile reports saved to {}",
        release.dss,
        CASES.len(),
        logs.display()
    );
    Ok(())
}

pub(crate) fn run(corpus: &Corpus, args: &[String]) -> Result<(), crate::repo::Failure> {
    let mut logs = corpus.root.join("target/xades-dss-results");
    let mut only_summarize = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--summarize" => only_summarize = true,
            "--results" => logs = absolute(args.next().ok_or("--results needs a directory")?)?,
            _ => return Err("usage: xades dss [--results DIR] [--summarize]".into()),
        }
    }
    if only_summarize {
        summarize(&logs)?;
        return Ok(());
    }
    Ok(execute(corpus, &logs)?)
}
