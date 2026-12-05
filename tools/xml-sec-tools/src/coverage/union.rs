//! Line coverage over every instrumented object, executions merged.
//!
//! An `#[no_mangle]` function keeps its symbol name in every object it is
//! compiled into (each test binary linking the crate, each C library), while
//! each build of the crate gives it another structural hash. One `llvm-cov`
//! run over all objects loads a function name once, from the first object that
//! has a profile record for it, so the executions recorded in the other
//! objects are dropped, and which object comes first follows directory order.
//! Here LLVM exports the lines of each object on its own and a line is
//! covered when any object executed it.

use std::collections::BTreeMap;

#[cfg(test)]
mod tests;

/// The `llvm-cov` invocation `cargo llvm-cov report -v` runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReportCommand {
    pub(crate) llvm_cov: String,
    pub(crate) profile: String,
    pub(crate) objects: Vec<String>,
    pub(crate) ignore: Vec<String>,
}

/// The `llvm-cov` command line in `log`, cargo-llvm-cov's verbose output.
/// cargo-llvm-cov owns which objects, profile and sources a report covers.
pub(crate) fn report_command(log: &str) -> Result<ReportCommand, String> {
    // The executable is shell-quoted when its path has a space, so each
    // command is parsed before its subcommand, the second word, is read; a
    // line that does not parse as shell words is another command.
    let (line, words) = log
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Running `")?.strip_suffix('`'))
        .filter_map(|command| Some((command, crate::repo::shell_words(command).ok()?)))
        .find(|(_, words)| {
            words
                .get(1)
                .is_some_and(|subcommand| subcommand == "report" || subcommand == "export")
        })
        .ok_or("cargo llvm-cov printed no llvm-cov command")?;
    let (llvm_cov, args) = words.split_first().ok_or("an empty llvm-cov command")?;
    let mut command = ReportCommand {
        llvm_cov: llvm_cov.clone(),
        profile: String::new(),
        objects: Vec::new(),
        ignore: Vec::new(),
    };
    let mut args = args.iter().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("llvm-cov {name} needs a value"))
        };
        if let Some(profile) = arg.strip_prefix("-instr-profile=") {
            profile.clone_into(&mut command.profile);
        } else if arg == "-object" {
            command.objects.push(value("-object")?);
        } else if let Some(regex) = arg.strip_prefix("-ignore-filename-regex=") {
            command.ignore.push(regex.to_owned());
        } else if arg == "-ignore-filename-regex" {
            command.ignore.push(value("-ignore-filename-regex")?);
        }
    }
    if command.profile.is_empty() || command.objects.is_empty() {
        return Err(format!(
            "llvm-cov command without a profile or objects: {line}"
        ));
    }
    Ok(command)
}

/// The `llvm-cov export` arguments giving the LCOV lines of `object` alone.
pub(crate) fn export_args(command: &ReportCommand, object: &str) -> Vec<String> {
    let mut args = vec![
        "export".to_owned(),
        "-format=lcov".to_owned(),
        "-skip-functions".to_owned(),
        format!("-instr-profile={}", command.profile),
    ];
    args.extend(
        command
            .ignore
            .iter()
            .map(|regex| format!("-ignore-filename-regex={regex}")),
    );
    args.extend(["-object".to_owned(), object.to_owned()]);
    args
}

/// Executable lines by source, with the executions every object recorded.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Lines(BTreeMap<String, BTreeMap<u32, u64>>);

impl Lines {
    /// Adds the `DA` records of one object's LCOV export.
    pub(crate) fn merge(&mut self, lcov: &str) -> Result<(), String> {
        let mut source: Option<&mut BTreeMap<u32, u64>> = None;
        for line in lcov.lines() {
            if let Some(name) = line.strip_prefix("SF:") {
                source = Some(self.0.entry(name.to_owned()).or_default());
            } else if let Some(record) = line.strip_prefix("DA:") {
                let mut fields = record.split(',');
                let parsed = (fields.next(), fields.next());
                let (Some(number), Some(count)) = parsed else {
                    return Err(format!("malformed LCOV line record: {line}"));
                };
                let number: u32 = number
                    .parse()
                    .map_err(|_| format!("malformed LCOV line number: {line}"))?;
                let count: u64 = count
                    .parse()
                    .map_err(|_| format!("malformed LCOV execution count: {line}"))?;
                let lines = source
                    .as_deref_mut()
                    .ok_or_else(|| format!("LCOV line record outside a source: {line}"))?;
                let total = lines.entry(number).or_default();
                *total = total
                    .checked_add(count)
                    .ok_or_else(|| format!("LCOV execution count overflows: {line}"))?;
            } else if line == "end_of_record" {
                source = None;
            }
        }
        Ok(())
    }

    /// The sources with executable lines.
    pub(crate) fn sources(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Executable lines and those executed by any object.
    pub(crate) fn totals(&self) -> (u64, u64) {
        let mut count = 0_u64;
        let mut covered = 0_u64;
        for lines in self.0.values() {
            for &executions in lines.values() {
                count += 1;
                covered += u64::from(executions > 0);
            }
        }
        (count, covered)
    }

    /// The merged lines as LCOV.
    pub(crate) fn lcov(&self) -> String {
        use std::fmt::Write as _;
        const INFALLIBLE: &str = "a String accepts every write";
        let mut text = String::new();
        for (source, lines) in &self.0 {
            let executed = lines.values().filter(|&&count| count > 0).count();
            writeln!(text, "SF:{source}").expect(INFALLIBLE);
            for (number, count) in lines {
                writeln!(text, "DA:{number},{count}").expect(INFALLIBLE);
            }
            writeln!(text, "LF:{}\nLH:{executed}\nend_of_record", lines.len()).expect(INFALLIBLE);
        }
        text
    }
}
