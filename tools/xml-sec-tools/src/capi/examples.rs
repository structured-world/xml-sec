//! The libxmlsec1 example programs under the generic source tier. Each donor
//! example is built unmodified against the oracle and, ported, against the
//! library, which must print what the oracle prints: the donor's result is
//! what the oracle built from the same checkout prints, since the result files the
//! donor commits beside the examples are not all regenerated with its code
//! (they stay inputs of the verification and decryption runs). The port is
//! the tier's edits only: libxml2 tree
//! calls renamed to the tree functions, libxslt's security preference calls
//! to ours, tree node fields read through their accessors, each file read by
//! the program and passed as bytes (`tests/examples/port.h`), and the library
//! setup of libxml2 and libxslt, which the library has no state for, and
//! master's private headers, whose structures the library declares publicly,
//! left out. An encryption's output is random, so the oracle's
//! decryption example recovers from it what it recovers from the donor's
//! result.

use super::{
    Library, Mode, Program, Target, XMLSEC1_CRATE, checked, compile_step, compiler,
    first_difference, keep_outputs, oracle_compile_step, oracle_program_step, program_step,
};
use crate::repo::{Failure, Run, describe, root};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

#[cfg(test)]
mod tests;

/// The libxmlsec1 checkout the examples are exported from, at the commit the
/// oracle was built from.
const DONOR: &str = "donors/xmlsec";

/// The examples' directory in the donor's tree.
const EXAMPLES: &str = "examples";

/// The directory of `port.h`, relative to the crate.
const PORT: &str = "tests/examples";

/// Where outputs are kept past the run, relative to the repository, as the
/// other programs' outputs are.
const KEPT: &str = "target/capi-xmlsec1";

/// Each libxml2 tree call to the tree function it is shaped like, each
/// call that reads a file to the helper of `port.h` that reads it in the
/// program and calls the memory entry point, and the crypto library's
/// initialization to the helper that also enables what the release does.
const RENAMES: [(&str, &str); 18] = [
    ("xmlSecCryptoInit", "portCryptoInit"),
    ("xsltNewSecurityPrefs", "xsNewSecurityPrefs"),
    ("xsltSetSecurityPrefs", "xsSetSecurityPrefs"),
    ("xsltSecurityForbid", "xsSecurityForbid"),
    ("xsltSetDefaultSecurityPrefs", "xsSetDefaultSecurityPrefs"),
    ("xsltFreeSecurityPrefs", "xsFreeSecurityPrefs"),
    ("xmlDocGetRootElement", "xsDocGetRootElement"),
    ("xmlFreeDoc", "xsFreeDoc"),
    ("xmlFreeNode", "xsFreeNode"),
    ("xmlAddChild", "xsAddChild"),
    ("xmlUnlinkNode", "xsUnlinkNode"),
    ("xmlStrEqual", "xsStrEqual"),
    ("xmlReadFile", "portReadFile"),
    ("xmlDocDump", "portDocDump"),
    ("xmlSecCryptoAppKeyLoadEx", "portCryptoAppKeyLoadEx"),
    ("xmlSecCryptoAppKeyCertLoad", "portCryptoAppKeyCertLoad"),
    (
        "xmlSecCryptoAppKeysMngrCertLoad",
        "portCryptoAppKeysMngrCertLoad",
    ),
    ("xmlSecKeyReadBinaryFile", "portKeyReadBinaryFile"),
];

/// Each tree node field to the accessor that reads it.
const FIELDS: [(&str, &str); 8] = [
    ("next", "xsNodeGetNext"),
    ("prev", "xsNodeGetPrev"),
    ("children", "xsNodeGetChildren"),
    ("last", "xsNodeGetLast"),
    ("parent", "xsNodeGetParent"),
    ("doc", "xsNodeGetDoc"),
    ("type", "xsNodeGetType"),
    ("name", "xsNodeName"),
];

/// libxml2's library initialization, cleanup and version check, and
/// libxslt's cleanup, each a statement of its own line in the examples.
const DROPPED: [&str; 4] = [
    "xmlInitParser();",
    "xmlCleanupParser();",
    "LIBXML_TEST_VERSION",
    "xsltCleanupGlobals();",
];

/// The start of an include of master's private headers: the library declares
/// the structures they hold in its public headers, as the release does.
const PRIVATE_INCLUDE: &str = "#include <xmlsec/private/";

/// The include that replaces libxslt's headers.
const XSLT_INCLUDE: &str = "#include <xs_xslt.h>";

fn is_identifier(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The identifiers of `text`, in order.
fn identifiers(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !is_identifier(c))
        .filter(|word| word.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
}

/// The variables `source` declares as `xmlNodePtr`.
fn node_variables(source: &str) -> BTreeSet<String> {
    let words: Vec<&str> = identifiers(source).collect();
    words
        .windows(2)
        .filter(|pair| pair[0] == "xmlNodePtr")
        .map(|pair| pair[1].to_owned())
        .collect()
}

/// `line` with each renamed identifier replaced and each read of a field of
/// one of `nodes` replaced by its accessor.
fn rename(line: &str, nodes: &BTreeSet<String>) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(start) = rest.find(|c: char| is_identifier(c)) {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest.find(|c: char| !is_identifier(c)).unwrap_or(rest.len());
        let word = &rest[..end];
        rest = &rest[end..];
        if let Some((_, to)) = RENAMES.iter().find(|(from, _)| *from == word) {
            out.push_str(to);
            continue;
        }
        if nodes.contains(word)
            && let Some(after) = rest.strip_prefix("->")
        {
            let field_end = after
                .find(|c: char| !is_identifier(c))
                .unwrap_or(after.len());
            let field = &after[..field_end];
            let assigned = after[field_end..].trim_start();
            // A write to the field has no accessor and stays, failing the build.
            let write = assigned.starts_with('=') && !assigned.starts_with("==");
            if let Some((_, accessor)) = FIELDS.iter().find(|(name, _)| *name == field)
                && !write
            {
                out.push_str(accessor);
                out.push('(');
                out.push_str(word);
                out.push(')');
                rest = &after[field_end..];
                continue;
            }
        }
        out.push_str(word);
    }
    out.push_str(rest);
    out
}

/// `source` ported to the library under the generic source tier.
///
/// # Errors
/// A source that includes no libxml2 header, or that makes one of libxml2's
/// setup calls in another form than its own statement line.
pub(crate) fn port(source: &str) -> Result<String, String> {
    let nodes = node_variables(source);
    let mut lines = Vec::new();
    let mut included = false;
    let mut xslt_included = false;
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("#include <libxml/") {
            if !included {
                lines.push("#include <port.h>".to_owned());
                included = true;
            }
            continue;
        }
        if trimmed.starts_with("#include <libxslt/") {
            if !xslt_included {
                lines.push(XSLT_INCLUDE.to_owned());
                xslt_included = true;
            }
            continue;
        }
        if DROPPED.contains(&trimmed) || trimmed.starts_with(PRIVATE_INCLUDE) {
            continue;
        }
        lines.push(rename(line, &nodes));
    }
    if !included {
        return Err("the program includes no libxml2 header".into());
    }
    let ported = lines.join("\n") + "\n";
    let setup = [
        "xmlInitParser",
        "xmlCleanupParser",
        "LIBXML_TEST_VERSION",
        "xsltCleanupGlobals",
    ];
    if let Some(left) = identifiers(&ported).find(|word| setup.contains(word)) {
        return Err(format!("{left} is not a statement of its own line"));
    }
    Ok(ported)
}

/// One run of an example in the donor's `make check`: its program and its
/// arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Case {
    pub(crate) program: String,
    pub(crate) args: Vec<String>,
}

impl Case {
    /// The result file the donor commits for this run, which a later run
    /// reads.
    fn result(&self) -> String {
        format!("{}-res.xml", self.program)
    }
}

/// The runs of the donor's `make check`, in its order: each recipe line
/// `./PROGRAM ARGS...` of its `check-*` targets. They follow the checked-out
/// build, whose runs differ (the release encrypts with `deskey.bin`, master
/// with `aeskey.bin`).
///
/// # Errors
/// A Makefile with no such recipe line.
pub(crate) fn cases(makefile: &str) -> Result<Vec<Case>, String> {
    let mut cases = Vec::new();
    let mut in_check = false;
    for line in makefile.lines() {
        if let Some(recipe) = line.strip_prefix('\t') {
            if in_check && let Some(command) = recipe.trim().strip_prefix("./") {
                let mut words = command
                    .split_whitespace()
                    .map(|word| word.trim_matches('"').to_owned());
                let program = words.next().ok_or("an empty recipe line")?;
                cases.push(Case {
                    program,
                    args: words.collect(),
                });
            }
            continue;
        }
        in_check = line.starts_with("check-") && line.contains(':');
    }
    if cases.is_empty() {
        return Err("the examples' Makefile has no check recipe".into());
    }
    Ok(cases)
}

/// How a case is compared.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Check<'c> {
    /// The library prints what the oracle prints.
    Oracle,
    /// The output is checked by `reader`, the later case that reads this
    /// case's result file: the oracle's build of it, given the library's
    /// output in place of that file, prints what it prints given the
    /// oracle's own output of the same run.
    Read { reader: &'c Case },
}

/// How `case` of `cases` is compared with the oracle: an encryption's output
/// is random, so it is read back by the case that reads its result file.
/// Everything else is compared as printed, line breaks included: release
/// 1.3.14 and master lay a signature's `KeyInfo` out alike.
///
/// # Errors
/// Such a case that no later case reads.
pub(crate) fn check<'c>(case: &Case, cases: &'c [Case]) -> Result<Check<'c>, String> {
    if !case.program.starts_with("encrypt") {
        return Ok(Check::Oracle);
    }
    let result = case.result();
    cases
        .iter()
        .find(|other| other.args.first() == Some(&result))
        .map(|reader| Check::Read { reader })
        .ok_or_else(|| format!("no case reads {result}, which {} writes", case.program))
}

/// The two builds of one example.
struct Built {
    program: String,
    ours: PathBuf,
    oracle: PathBuf,
}

/// The flags each side compiles with: the library's pkg-config defines and
/// the oracle's pkg-config output with its run path.
pub(crate) struct Flags<'a> {
    pub(crate) ours: &'a [String],
    pub(crate) oracle: &'a [String],
}

/// Builds every example of the donor's `make check` once against the oracle
/// as the donor wrote it and once ported against the library, then runs each
/// case.
pub(crate) fn qualify(
    host: &str,
    prefix: &Path,
    library: &Library,
    flags: &Flags<'_>,
    scratch: &Path,
    runner: &mut impl Run,
) -> Result<(), Failure> {
    // The examples, their recipes and fixtures are the installed build's own,
    // exported from its commit as the installer exports a local source: a
    // checkout at another commit, or edits in it, cannot change the cases.
    let installed = crate::xmlsec1_headers::installed_commit(prefix)?;
    let donor = root().join(DONOR).display().to_string();
    let archive = scratch.join("donor-examples.tar");
    let exported = runner.stdout(&crate::repo::Step::new(
        "export the donor examples",
        "git",
        &[
            "-C",
            &donor,
            "archive",
            "--format=tar",
            "-o",
            &archive.display().to_string(),
            &installed,
            EXAMPLES,
        ],
    ))?;
    if !exported.0.success() {
        return Err(format!(
            "{donor} has no commit {installed}, which the oracle under {} was built from; \
             run `git -C {donor} fetch origin {installed}`",
            prefix.display()
        )
        .into());
    }
    let (status, _) = runner.stdout(&crate::repo::Step::new(
        "unpack the donor examples",
        "tar",
        &[
            "-xf",
            &archive.display().to_string(),
            "-C",
            &scratch.display().to_string(),
        ],
    ))?;
    if !status.success() {
        return Err(format!("unpack {}", archive.display()).into());
    }
    let examples = scratch.join(EXAMPLES);
    let makefile = examples.join("Makefile");
    let cases = cases(
        &std::fs::read_to_string(&makefile)
            .map_err(|error| format!("read {}: {error}", makefile.display()))?,
    )?;
    let built = build(host, &examples, &cases, library, flags, scratch, runner)?;
    let run = Runs {
        examples: &examples,
        prefix,
        library,
        built: &built,
    };
    // Every case runs, so one pass names every difference.
    let mut differing = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let outcome = check(case, &cases)
            .map_err(Failure::from)
            .and_then(|check| run.case(index, case, &check, runner));
        match outcome {
            Ok(label) => println!("xml-sec-xmlsec1: example {label}: as libxmlsec1 prints it"),
            Err(failure) => differing.push(failure.message),
        }
    }
    if differing.is_empty() {
        Ok(())
    } else {
        Err(differing.join("\n").into())
    }
}

/// What running a case needs: the examples' directory, the oracle and the
/// library, and the builds of every example.
struct Runs<'a> {
    examples: &'a Path,
    prefix: &'a Path,
    library: &'a Library,
    built: &'a [Built],
}

impl Runs<'_> {
    fn find(&self, program: &str) -> Result<&Built, String> {
        self.built
            .iter()
            .find(|each| each.program == program)
            .ok_or_else(|| format!("example {program} was not built"))
    }

    /// What `program` run with `args` in the examples' directory did, the
    /// oracle's build when `oracle`.
    ///
    /// # Errors
    /// A failure for any reason but a disabled transform.
    fn output(
        &self,
        runner: &mut impl Run,
        program: &Path,
        args: &[PathBuf],
        oracle: bool,
    ) -> Result<Outcome, Failure> {
        let mut step = if oracle {
            oracle_program_step(program, args, self.prefix, self.library)
        } else {
            program_step(program, args, self.library)
        };
        step.directory = Some(self.examples.to_path_buf());
        let (status, printed) = runner.stdout(&step)?;
        if status.success() {
            return Ok(Outcome::Printed(printed));
        }
        // Master refuses its own examples of algorithms it disables; its
        // error report, on standard error, says which. That takes a second
        // run, which must end as the first did.
        let (again, text) = runner.combined(&step)?;
        refusal(again, &text)
            .filter(|_| again == status)
            .ok_or_else(|| format!("{} ({}):\n{printed}", step.label, describe(status)).into())
    }

    /// Runs `case` against both builds as `check` compares it and returns
    /// its label when they agree.
    fn case(
        &self,
        index: usize,
        case: &Case,
        check: &Check<'_>,
        runner: &mut impl Run,
    ) -> Result<String, Failure> {
        let each = self.find(&case.program)?;
        let args: Vec<PathBuf> = case.args.iter().map(PathBuf::from).collect();
        let label = format!("{} {}", case.program, case.args.join(" "));
        match check {
            Check::Oracle => {
                let expected = self.output(runner, &each.oracle, &args, true)?;
                compare(
                    &label,
                    &expected,
                    &self.output(runner, &each.ours, &args, false)?,
                )?;
            }
            Check::Read { reader } => {
                // Kept where a failed comparison keeps its outputs: a random
                // encryption cannot be produced again to inspect it.
                let kept = root().join(KEPT);
                std::fs::create_dir_all(&kept)
                    .map_err(|error| format!("create {}: {error}", kept.display()))?;
                let write = |side: &str, text: &str| {
                    let path = kept.join(format!("example-{index}-{}-{side}.xml", case.program));
                    std::fs::write(&path, text)
                        .map_err(|error| format!("write {}: {error}", path.display()))?;
                    Ok::<_, String>(path)
                };
                let ours = self.output(runner, &each.ours, &args, false)?;
                let theirs = self.output(runner, &each.oracle, &args, true)?;
                let (Outcome::Printed(ours), Outcome::Printed(theirs)) = (&ours, &theirs) else {
                    // There is no output to read back.
                    compare(&label, &theirs, &ours)?;
                    return Ok(label);
                };
                let produced = write("ours", ours)?;
                let reference = write("oracle", theirs)?;
                let program = &self.find(&reader.program)?.oracle;
                // The reader's own arguments, the document first.
                let with = |document: PathBuf| {
                    let mut args = vec![document];
                    args.extend(reader.args.iter().skip(1).map(PathBuf::from));
                    args
                };
                let expected = self.output(runner, program, &with(reference), true)?;
                let read = self.output(runner, program, &with(produced), true)?;
                compare(
                    &format!("{label} read by {}", reader.program),
                    &expected,
                    &read,
                )?;
            }
        }
        Ok(label)
    }
}

/// Each example of the cases, built from the donor source against the oracle
/// and from its port against the library.
fn build(
    host: &str,
    examples: &Path,
    cases: &[Case],
    library: &Library,
    flags: &Flags<'_>,
    scratch: &Path,
    runner: &mut impl Run,
) -> Result<Vec<Built>, Failure> {
    let mut ours_flags = flags.ours.to_vec();
    ours_flags.push(format!(
        "-I{}",
        root().join(XMLSEC1_CRATE).join(PORT).display()
    ));
    let mut programs: Vec<&str> = cases.iter().map(|case| case.program.as_str()).collect();
    programs.sort_unstable();
    programs.dedup();
    let mut built = Vec::new();
    for program in programs {
        let source = examples.join(format!("{program}.c"));
        let text = std::fs::read_to_string(&source)
            .map_err(|error| format!("read {}: {error}", source.display()))?;
        let ported = scratch.join(format!("example-{program}.c"));
        std::fs::write(
            &ported,
            port(&text).map_err(|error| format!("{program}: {error}"))?,
        )
        .map_err(|error| format!("write {}: {error}", ported.display()))?;
        let compiler = compiler(host, &source)?;
        let ours = scratch.join(format!(
            "example-{program}-ours{}",
            std::env::consts::EXE_SUFFIX
        ));
        let oracle = scratch.join(format!(
            "example-{program}-oracle{}",
            std::env::consts::EXE_SUFFIX
        ));
        checked(
            runner,
            &compile_step(
                &compiler,
                Mode::Plain,
                Target::Xmlsec1,
                &Program {
                    source: &ported,
                    output: &ours,
                    flags: &ours_flags,
                },
                library,
            )?,
        )?;
        checked(
            runner,
            &oracle_compile_step(
                &compiler,
                &Program {
                    source: &source,
                    output: &oracle,
                    flags: flags.oracle,
                },
            ),
        )?;
        built.push(Built {
            program: program.to_owned(),
            ours,
            oracle,
        });
    }
    Ok(built)
}

/// What a run of an example did.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// It succeeded and printed this.
    Printed(String),
    /// It exited with `code` over transforms its library disables; `reports`
    /// has one line for each error report naming one.
    Disabled { code: i32, reports: String },
}

/// The refusal a run that ended with `status` and reported `text` made over
/// disabled transforms, if it made one. A run ended by a signal has no exit
/// code: it crashed, whatever it reported before.
fn refusal(status: ExitStatus, text: &str) -> Option<Outcome> {
    let code = status.code().filter(|&code| code != 0)?;
    let reports = disabled_transforms(text)?;
    Some(Outcome::Disabled { code, reports })
}

/// The transforms the error reports in `text` name as disabled, a line each:
/// a report from its object on, without the function and source line that
/// found it, which are each library's own.
fn disabled_transforms(text: &str) -> Option<String> {
    let mut disabled = String::new();
    for line in text.lines().filter(|line| line.contains(":error=35:")) {
        let (_, report) = line.split_once(":obj=")?;
        disabled.push_str(report);
        disabled.push('\n');
    }
    (!disabled.is_empty()).then_some(disabled)
}

/// Fails unless both sides did the same, with the first line where `actual`
/// differs from `expected`.
fn compare(label: &str, expected: &Outcome, actual: &Outcome) -> Result<(), Failure> {
    if expected == actual {
        return Ok(());
    }
    let (Outcome::Printed(expected), Outcome::Printed(actual)) = (expected, actual) else {
        return Err(format!(
            "example {label} ends differently from libxmlsec1: {expected:?}, ours {actual:?}"
        )
        .into());
    };
    // Lines agree when only the line endings or a final newline differ.
    let difference = first_difference(expected, actual)
        .unwrap_or_else(|| "the outputs differ in line endings or a final newline".to_owned());
    let name: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let kept = keep_outputs(&format!("example-{name}"), expected, actual);
    Err(format!("example {label} prints differently from libxmlsec1: {difference}{kept}").into())
}
