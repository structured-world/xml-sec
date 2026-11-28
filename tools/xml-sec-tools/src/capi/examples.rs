//! The libxmlsec1 example programs under the generic source tier. Each donor
//! example is built unmodified against the oracle, which must print the
//! donor's committed result where the example's output is deterministic.
//! The same source, ported, is built against the library, which must print
//! what the oracle prints. The port is the tier's edits only: libxml2 tree
//! calls renamed to the tree functions, tree node fields read through their
//! accessors, each file read by the program and passed as bytes
//! (`tests/examples/port.h`), and libxml2's library setup, which the tree has
//! no state for, left out. An encryption's output is random, so the oracle's
//! decryption example recovers from it what it recovers from the donor's
//! result.

use super::{
    Library, Mode, Program, Target, XMLSEC1_CRATE, checked, compile_step, compiler,
    first_difference, oracle_compile_step, oracle_program_step, program_step, standard_output,
};
use crate::repo::{Failure, Run, root};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// The donor examples, in the checkout of the pinned libxmlsec1.
const EXAMPLES: &str = "donors/xmlsec/examples";

/// The directory of `port.h`, relative to the crate.
const PORT: &str = "tests/examples";

/// Each libxml2 tree call to the tree function it is shaped like, and each
/// call that reads a file to the helper of `port.h` that reads it in the
/// program and calls the memory entry point.
const RENAMES: [(&str, &str); 12] = [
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

/// libxml2's library initialization, cleanup and version check, each a
/// statement of its own line in the examples.
const DROPPED: [&str; 3] = [
    "xmlInitParser();",
    "xmlCleanupParser();",
    "LIBXML_TEST_VERSION",
];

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
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("#include <libxml/") {
            if !included {
                lines.push("#include <port.h>".to_owned());
                included = true;
            }
            continue;
        }
        if DROPPED.contains(&trimmed) {
            continue;
        }
        lines.push(rename(line, &nodes));
    }
    if !included {
        return Err("the program includes no libxml2 header".into());
    }
    let ported = lines.join("\n") + "\n";
    let setup = ["xmlInitParser", "xmlCleanupParser", "LIBXML_TEST_VERSION"];
    if let Some(left) = identifiers(&ported).find(|word| setup.contains(word)) {
        return Err(format!("{left} is not a statement of its own line"));
    }
    Ok(ported)
}

/// What one run of an example must print.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Check {
    /// The oracle prints the donor's committed result, the library what the
    /// oracle prints.
    Donor(&'static str),
    /// The library prints what the oracle prints.
    Oracle,
    /// The output is random: the oracle's `decrypt` example, given `key`
    /// after the document, recovers from the library's output what it
    /// recovers from the donor's result `reference`.
    Decrypted {
        decrypt: &'static str,
        key: &'static [&'static str],
        reference: &'static str,
    },
}

/// One run of an example: its program, its arguments and what it must print.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Case {
    pub(crate) program: &'static str,
    pub(crate) args: &'static [&'static str],
    pub(crate) check: Check,
}

const fn case(program: &'static str, args: &'static [&'static str], check: Check) -> Case {
    Case {
        program,
        args,
        check,
    }
}

/// The runs of the donor's `make check`, in its order.
pub(crate) const CASES: [Case; 20] = [
    case(
        "sign1",
        &["sign1-tmpl.xml", "rsakey.pem", "test-key-name"],
        Check::Donor("sign1-res.xml"),
    ),
    case(
        "sign2",
        &["sign2-doc.xml", "rsakey.pem", "test-key-name"],
        Check::Donor("sign2-res.xml"),
    ),
    case(
        "sign3",
        &["sign3-doc.xml", "rsakey.pem", "rsacert.pem"],
        Check::Donor("sign3-res.xml"),
    ),
    case(
        "sign4",
        &["sign4-doc.xml", "data", "rsakey.pem", "rsacert.pem"],
        Check::Donor("sign4-res.xml"),
    ),
    case(
        "verify1",
        &["sign1-res.xml", "rsapub.pem", "test-key-name"],
        Check::Oracle,
    ),
    case(
        "verify1",
        &["sign2-res.xml", "rsapub.pem", "test-key-name"],
        Check::Oracle,
    ),
    case(
        "verify2",
        &["sign1-res.xml", "rsapub.pem", "test-key-name"],
        Check::Oracle,
    ),
    case(
        "verify2",
        &["sign2-res.xml", "rsapub.pem", "test-key-name"],
        Check::Oracle,
    ),
    case(
        "verify3",
        &["sign3-res.xml", "ca2cert.pem", "cacert.pem"],
        Check::Oracle,
    ),
    case(
        "verify4",
        &["sign4-res.xml", "data", "ca2cert.pem", "cacert.pem"],
        Check::Oracle,
    ),
    case(
        "verify-saml",
        &["verify-saml-res.xml", "ca2cert.pem", "cacert.pem"],
        Check::Oracle,
    ),
    case(
        "encrypt1",
        &["encrypt1-tmpl.xml", "aeskey.bin"],
        Check::Decrypted {
            decrypt: "decrypt1",
            key: &["aeskey.bin"],
            reference: "encrypt1-res.xml",
        },
    ),
    case(
        "encrypt2",
        &["encrypt2-doc.xml", "aeskey.bin"],
        Check::Decrypted {
            decrypt: "decrypt1",
            key: &["aeskey.bin"],
            reference: "encrypt2-res.xml",
        },
    ),
    case(
        "encrypt3",
        &["encrypt3-doc.xml", "rsakey.pem"],
        Check::Decrypted {
            decrypt: "decrypt3",
            key: &[],
            reference: "encrypt3-res.xml",
        },
    ),
    case(
        "decrypt1",
        &["encrypt1-res.xml", "aeskey.bin"],
        Check::Oracle,
    ),
    case(
        "decrypt1",
        &["encrypt2-res.xml", "aeskey.bin"],
        Check::Oracle,
    ),
    case(
        "decrypt2",
        &["encrypt1-res.xml", "aeskey.bin"],
        Check::Oracle,
    ),
    case(
        "decrypt2",
        &["encrypt2-res.xml", "aeskey.bin"],
        Check::Oracle,
    ),
    case("decrypt3", &["encrypt1-res.xml"], Check::Oracle),
    case("decrypt3", &["encrypt2-res.xml"], Check::Oracle),
];

/// The two builds of one example.
struct Built {
    program: &'static str,
    ours: PathBuf,
    oracle: PathBuf,
}

/// The flags each side compiles with: the library's pkg-config defines and
/// the oracle's pkg-config output with its run path.
pub(crate) struct Flags<'a> {
    pub(crate) ours: &'a [String],
    pub(crate) oracle: &'a [String],
}

/// Builds every example once against the oracle as the donor wrote it and
/// once ported against the library, then runs each case.
pub(crate) fn qualify(
    host: &str,
    prefix: &Path,
    library: &Library,
    flags: &Flags<'_>,
    scratch: &Path,
    runner: &mut impl Run,
) -> Result<(), Failure> {
    let examples = root().join(EXAMPLES);
    let built = build(host, &examples, library, flags, scratch, runner)?;
    let find = |program: &str| {
        built
            .iter()
            .find(|each| each.program == program)
            .ok_or_else(|| format!("example {program} was not built"))
    };
    for (index, case) in CASES.iter().enumerate() {
        let each = find(case.program)?;
        let args: Vec<PathBuf> = case.args.iter().map(PathBuf::from).collect();
        let run_ours = |runner: &mut _| {
            let mut step = program_step(&each.ours, &args, library);
            step.directory = Some(examples.clone());
            standard_output(runner, &step)
        };
        let run_oracle = |runner: &mut _, program: &Path, args: &[PathBuf]| {
            let mut step = oracle_program_step(program, args, prefix, library);
            step.directory = Some(examples.clone());
            standard_output(runner, &step)
        };
        let label = format!("{} {}", case.program, case.args.join(" "));
        match case.check {
            Check::Donor(result) => {
                let donor = std::fs::read_to_string(examples.join(result))
                    .map_err(|error| format!("read {result}: {error}"))?;
                let expected = run_oracle(runner, &each.oracle, &args)?;
                if let Some(difference) = first_difference(&donor, &expected) {
                    return Err(format!(
                        "example {label}: the oracle does not print {result}: {difference}"
                    )
                    .into());
                }
                compare(&label, &expected, &run_ours(runner)?)?;
            }
            Check::Oracle => {
                let expected = run_oracle(runner, &each.oracle, &args)?;
                compare(&label, &expected, &run_ours(runner)?)?;
            }
            Check::Decrypted {
                decrypt,
                key,
                reference,
            } => {
                let produced = scratch.join(format!("example-{index}-{}.xml", case.program));
                std::fs::write(&produced, run_ours(runner)?)
                    .map_err(|error| format!("write {}: {error}", produced.display()))?;
                let decryptor = &find(decrypt)?.oracle;
                let with_key = |document: PathBuf| {
                    let mut args = vec![document];
                    args.extend(key.iter().map(PathBuf::from));
                    args
                };
                let expected = run_oracle(runner, decryptor, &with_key(PathBuf::from(reference)))?;
                let recovered = run_oracle(runner, decryptor, &with_key(produced))?;
                compare(
                    &format!("{label} decrypted by {decrypt}"),
                    &expected,
                    &recovered,
                )?;
            }
        }
        println!("xml-sec-xmlsec1: example {label}: as libxmlsec1 prints it");
    }
    Ok(())
}

/// Each example of the cases, built from the donor source against the oracle
/// and from its port against the library.
fn build(
    host: &str,
    examples: &Path,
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
    let mut programs: Vec<&'static str> = CASES.iter().map(|case| case.program).collect();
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
            program,
            ours,
            oracle,
        });
    }
    Ok(built)
}

/// Fails with the first line where `actual` differs from `expected`.
fn compare(label: &str, expected: &str, actual: &str) -> Result<(), Failure> {
    match first_difference(expected, actual) {
        None => Ok(()),
        Some(difference) => {
            Err(format!("example {label} prints differently from libxmlsec1: {difference}").into())
        }
    }
}
