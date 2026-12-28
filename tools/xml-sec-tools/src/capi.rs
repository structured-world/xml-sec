//! `capi [--sanitize | --xmlsec1]`: qualifies the C ABI as C and C++ callers
//! see it, for the clean C API and for the document-tree library that exports
//! it together with the tree functions and its own entry point. Cargo builds
//! each shared library and names it in its artifact messages; the round-trip
//! programs are built against the headers and that library with the
//! platform's compiler and run, linking no other library, and the library
//! must export exactly the functions its headers declare. `--sanitize`, on
//! Linux, builds the libraries and runs the crates' tests with the address
//! sanitizer on nightly, and builds the programs with the address (leak
//! checking included) and undefined behavior sanitizers. `--xmlsec1`
//! qualifies the libxmlsec1-compatible library against the libxmlsec1 oracle
//! installed under `XMLSEC1_PREFIX`: every program, including one generated
//! from the binary baseline that prints every recorded structure layout, is
//! built once against the oracle (with `XS_ORACLE`, so its tree calls are
//! libxml2's) and once against the library, and both must print the same.
//! A program that writes the documents it signs into the directory it is
//! given is then run with `verify` on the other side's directory, so each
//! library verifies what the other signed, and both must print the same.

use crate::repo::{Failure, Run, Step, System, describe, require, root};
use object::{NameOrOrdinal, Object as _};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

mod abi;
mod examples;
#[cfg(test)]
mod tests;

const HEADER: &str = "crates/xml-sec-capi/include/xml_sec.h";
/// Declared for libraries built with the FIPS engine only.
const FIPS_ONLY: &str = "xs_provider_new_aws_lc_fips";
/// The tree functions' header.
const TREE_HEADER: &str = "crates/xml-sec-libxml2/include/xs_tree.h";
/// The header of the XSLT security preferences shaped like libxslt's.
const XSLT_HEADER: &str = "crates/xml-sec-libxslt/include/xs_xslt.h";

/// How the library and the programs are built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Plain,
    Sanitized,
}

/// A shared library this command qualifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    /// The clean C API.
    Clean,
    /// The document-tree library, which reexports the clean C API.
    Libxml2,
    /// The libxmlsec1-compatible library, which reexports both.
    Xmlsec1,
}

/// The libxmlsec1-compatible crate, its headers and its pkg-config template.
const XMLSEC1_CRATE: &str = "crates/xml-sec-xmlsec1";
/// The binary baseline of the tuple CI records.
const ABI_BASELINE: &str = "compatibility/libxmlsec1-abi-linux-x86_64.json";
/// The pkg-config package of the oracle.
const XMLSEC1: &str = "xmlsec1";

impl Target {
    pub(crate) const fn package(self) -> &'static str {
        match self {
            Self::Clean => "xml-sec-capi",
            Self::Libxml2 => "xml-sec-libxml2",
            Self::Xmlsec1 => "xml-sec-xmlsec1",
        }
    }

    /// The library name cargo reports and the linker resolves.
    pub(crate) const fn artifact(self) -> &'static str {
        match self {
            Self::Clean => "xml_sec_capi",
            Self::Libxml2 => "xml_sec_libxml2",
            Self::Xmlsec1 => "xml_sec_xmlsec1",
        }
    }

    const fn crate_dir(self) -> &'static str {
        match self {
            Self::Clean => "crates/xml-sec-capi",
            Self::Libxml2 => "crates/xml-sec-libxml2",
            Self::Xmlsec1 => XMLSEC1_CRATE,
        }
    }

    /// Every header of the clean surface whose functions the library exports.
    pub(crate) const fn headers(self) -> &'static [&'static str] {
        match self {
            Self::Clean => &[HEADER],
            Self::Libxml2 => &[
                HEADER,
                "crates/xml-sec-libxml2/include/xml_sec_libxml2.h",
                TREE_HEADER,
            ],
            Self::Xmlsec1 => &[
                HEADER,
                "crates/xml-sec-libxml2/include/xml_sec_libxml2.h",
                TREE_HEADER,
                XSLT_HEADER,
            ],
        }
    }

    /// The include directories the target's programs compile with.
    fn includes(self) -> Vec<String> {
        if self == Self::Xmlsec1 {
            // Programs include `<xmlsec/...>` from the crate's tree, the tree
            // and XSLT headers it includes, and the programs' shared `tree.h`.
            return [
                root().join(XMLSEC1_CRATE).join("include"),
                root().join(TREE_HEADER).with_file_name(""),
                root().join(XSLT_HEADER).with_file_name(""),
                root().join(XMLSEC1_CRATE).join("tests/c"),
            ]
            .iter()
            .map(|directory| directory.display().to_string())
            .collect();
        }
        let mut directories: Vec<String> = self
            .headers()
            .iter()
            .map(|header| {
                let header = root().join(header);
                header
                    .parent()
                    .expect("a header lies in a directory")
                    .display()
                    .to_string()
            })
            .collect();
        // Headers of one directory are listed together.
        directories.dedup();
        directories
    }

    /// The round-trip programs, relative to the crate.
    const fn sources(self) -> &'static [&'static str] {
        match self {
            Self::Clean => &["tests/c/roundtrip.c", "tests/cpp/roundtrip.cpp"],
            Self::Libxml2 => &["tests/c/roundtrip.c"],
            Self::Xmlsec1 => &[
                "tests/c/core.c",
                "tests/c/nodeset.c",
                "tests/c/base64.c",
                "tests/c/bn.c",
                "tests/c/transforms.c",
                "tests/c/xpath.c",
                "tests/c/xslt.c",
                "tests/c/parser.c",
                "tests/c/keysdata.c",
                "tests/c/errors.c",
                "tests/c/io.c",
                "tests/c/library.c",
                "tests/c/xmltree.c",
                "tests/c/templates.c",
                "tests/c/keys.c",
                "tests/c/symkeys.c",
                "tests/c/asymkeys.c",
                "tests/c/keyinfo.c",
                "tests/c/digests.c",
                "tests/c/hmac.c",
                "tests/c/signatures.c",
                "tests/c/ciphers.c",
                "tests/c/app.c",
                "tests/c/x509.c",
                "tests/c/xmldsig.c",
                "tests/c/signing.c",
                "tests/c/asic.c",
                "tests/c/custom.c",
                "tests/c/xmlenc.c",
            ],
        }
    }
}

/// The libraries qualified here: both build wherever the core does.
pub(crate) const fn targets() -> &'static [Target] {
    &[Target::Clean, Target::Libxml2]
}

/// The library build: cargo's own messages name the artifacts, whatever the
/// build-directory layout.
pub(crate) fn build_step(target: Target, mode: Mode, host: &str, rustflags: Option<&str>) -> Step {
    let mut args = vec![
        "build",
        "-p",
        target.package(),
        "--lib",
        "--message-format=json-render-diagnostics",
    ];
    // The oracle libxmlsec1 is configured with MD5 and RIPEMD-160, so the
    // library under comparison carries the same klasses.
    if target == Target::Xmlsec1 {
        args.extend(["--features", "legacy-algorithms"]);
    }
    cargo_step("build library", mode, host, rustflags, &args)
}

/// The crates' own tests, run under the sanitizer with their libraries.
pub(crate) fn test_step(host: &str, rustflags: Option<&str>) -> Step {
    let mut args = vec!["nextest", "run"];
    for target in targets() {
        args.extend(["-p", target.package()]);
    }
    args.extend(["-p", Target::Xmlsec1.package()]);
    cargo_step("sanitized tests", Mode::Sanitized, host, rustflags, &args)
}

fn cargo_step(label: &str, mode: Mode, host: &str, rustflags: Option<&str>, args: &[&str]) -> Step {
    match mode {
        Mode::Plain => Step::new(label, "cargo", args),
        Mode::Sanitized => {
            // An explicit target keeps the sanitizer out of build scripts and
            // procedural macros, which run on the host toolchain.
            let args = [&["+nightly"][..], args, &["--target", host]].concat();
            let flags = match rustflags.filter(|flags| !flags.trim().is_empty()) {
                Some(flags) => format!("{flags} -Zsanitizer=address"),
                None => "-Zsanitizer=address".to_owned(),
            };
            Step::new(label, "cargo", &args).with_env("RUSTFLAGS", flags)
        }
    }
}

/// The host triple `rustc -vV` reports.
pub(crate) fn host(version: &str) -> Result<String, String> {
    version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(|host| host.trim().to_owned())
        .ok_or_else(|| "rustc -vV reported no host".to_owned())
}

/// The shared library cargo built, its import library on Windows, and the
/// static library when the crate builds one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Library {
    pub(crate) shared: PathBuf,
    pub(crate) import: Option<PathBuf>,
    pub(crate) archive: Option<PathBuf>,
}

impl Library {
    pub(crate) fn directory(&self) -> &Path {
        self.shared
            .parent()
            .expect("an artifact path names its directory")
    }
}

/// The library named by the `compiler-artifact` message of `target`'s crate
/// in `messages`, cargo's JSON output.
pub(crate) fn library(messages: &str, target: Target, suffix: &str) -> Result<Library, String> {
    let package = target.package();
    for line in messages.lines() {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if message["reason"] != "compiler-artifact"
            || message["target"]["name"] != target.artifact()
        {
            continue;
        }
        let files: Vec<PathBuf> = message["filenames"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(PathBuf::from)
            .collect();
        let named = |end: &str| {
            files
                .iter()
                .find(|file| file.to_string_lossy().ends_with(end))
                .cloned()
        };
        let shared = named(suffix)
            .ok_or_else(|| format!("cargo reported no shared library for {package}"))?;
        let archive = files.iter().find(|file| is_archive(file)).cloned();
        return Ok(Library {
            shared,
            import: named(".dll.lib"),
            archive,
        });
    }
    Err(format!("cargo reported no artifact for {package}"))
}

/// Whether `path` is a static library: an `.a` or `.lib` archive that is not
/// an import library (`.dll.a` for MinGW, `.dll.lib` for MSVC), whose name
/// ends in the same extension.
pub(crate) fn is_archive(path: &Path) -> bool {
    let has = |path: &Path, extension: &str| {
        path.extension()
            .is_some_and(|found| found.eq_ignore_ascii_case(extension))
    };
    let stem = Path::new(path.file_stem().unwrap_or_default());
    (has(path, "a") || has(path, "lib")) && !has(stem, "dll")
}

/// Function names of the clean surface and the tree functions `header`
/// declares.
pub(crate) fn declared(header: &str) -> BTreeSet<String> {
    declared_with(header, "xs")
}

/// Function names starting with `prefix` that `header` declares: the
/// identifier right before a parameter list, outside comments and
/// preprocessor lines. libxmlsec1 aligns its parameter lists with spaces and
/// sometimes starts one on the line after the name.
pub(crate) fn declared_with(header: &str, prefix: &str) -> BTreeSet<String> {
    let identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let code: Vec<&str> = header
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !["/*", "*", "#"]
                .iter()
                .any(|start| trimmed.starts_with(start))
        })
        .collect();
    let code = code.join("\n");
    let mut names = BTreeSet::new();
    let mut rest = code.as_str();
    while let Some(open) = rest.find('(') {
        let before = rest[..open].trim_end();
        let start = before
            .rfind(|c: char| !identifier(c))
            .map_or(0, |at| at + 1);
        rest = &rest[open + 1..];
        // `type (*name)(...)` declares a function pointer, whose return type
        // is not a function.
        let pointer = rest.trim_start().starts_with('*');
        if !pointer && before[start..].starts_with(prefix) {
            names.insert(before[start..].to_owned());
        }
    }
    names
}

/// Every name the shared library at `path` exports, whatever its prefix, so
/// a symbol no header declares (a Rust item exported by accident) is seen.
pub(crate) fn exported(path: &Path) -> Result<BTreeSet<String>, String> {
    exported_with(path, "")
}

/// Names starting with `prefix` the shared library at `path` exports.
pub(crate) fn exported_with(path: &Path, prefix: &str) -> Result<BTreeSet<String>, String> {
    let data = std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let file = object::File::parse(&*data)
        .map_err(|error| format!("parse {}: {error}", path.display()))?;
    let mut names = BTreeSet::new();
    for export in file
        .exports()
        .map_err(|error| format!("exports of {}: {error}", path.display()))?
    {
        let export = export.map_err(|error| format!("export of {}: {error}", path.display()))?;
        let NameOrOrdinal::Name(name) = export.into_name() else {
            continue;
        };
        let name = String::from_utf8_lossy(&name);
        // Mach-O prefixes C symbols with an underscore.
        let name = match file.format() {
            object::BinaryFormat::MachO => name.strip_prefix('_').unwrap_or(&name),
            _ => &name,
        };
        if name.starts_with(prefix) {
            names.insert(name.to_owned());
        }
    }
    Ok(names)
}

/// The header's functions that the library must export: all of them, except
/// the FIPS engine's constructor in a library built without it.
pub(crate) fn symbol_mismatch(
    declared: &BTreeSet<String>,
    exported: &BTreeSet<String>,
) -> Option<String> {
    let undeclared: Vec<&String> = exported.difference(declared).collect();
    let missing: Vec<&String> = declared
        .difference(exported)
        .filter(|name| *name != FIPS_ONLY)
        .collect();
    (!undeclared.is_empty() || !missing.is_empty()).then(|| {
        format!("exported but not declared: {undeclared:?}; declared but not exported: {missing:?}")
    })
}

/// A program to build against `library`: its source, the executable it
/// becomes, and the compiler and linker flags of the libraries it calls
/// directly besides the target's own.
pub(crate) struct Program<'a> {
    pub(crate) source: &'a Path,
    pub(crate) output: &'a Path,
    pub(crate) flags: &'a [String],
}

/// The compiler invocation that builds `program` against `target`'s headers
/// and `library`.
pub(crate) fn compile_step(
    compiler: &cc::Tool,
    mode: Mode,
    target: Target,
    program: &Program<'_>,
    library: &Library,
) -> Result<Step, String> {
    let Program {
        source,
        output,
        flags,
    } = *program;
    let directory = library.directory().display().to_string();
    let cpp = source
        .extension()
        .is_some_and(|extension| extension == "cpp");
    let mut args = host_args(compiler);
    args.push(source.display().to_string());
    if compiler.is_like_msvc() {
        let import = library
            .import
            .as_ref()
            .ok_or_else(|| format!("cargo reported no import library for {}", target.package()))?;
        args.extend(
            target
                .includes()
                .into_iter()
                .map(|include| format!("/I{include}")),
        );
        // The consumer's defines, written as MSVC spells them.
        args.extend(
            flags
                .iter()
                .filter_map(|flag| flag.strip_prefix("-D").map(|define| format!("/D{define}"))),
        );
        args.extend([
            (if cpp { "/std:c++17" } else { "/std:c11" }).to_owned(),
            // The programs read their key files with portable stdio.
            "/D_CRT_SECURE_NO_WARNINGS".to_owned(),
            "/WX".to_owned(),
            format!("/Fe{}", output.display()),
            format!(
                "/Fo{}\\",
                output.parent().expect("output directory").display()
            ),
            "/link".to_owned(),
            import.display().to_string(),
        ]);
    } else {
        for include in target.includes() {
            args.extend(["-I".to_owned(), include]);
        }
        args.extend([
            (if cpp { "-std=c++17" } else { "-std=c99" }).to_owned(),
            "-Werror".to_owned(),
            "-o".to_owned(),
            output.display().to_string(),
            "-L".to_owned(),
            directory.clone(),
            format!("-l{}", target.artifact()),
        ]);
        // A PE executable has no run path; Windows finds the DLL on `PATH`.
        if !cfg!(windows) {
            args.push(format!("-Wl,-rpath,{directory}"));
        }
        args.extend(flags.iter().cloned());
        if mode == Mode::Sanitized {
            args.extend([
                "-fsanitize=address,undefined".to_owned(),
                "-fno-sanitize-recover=all".to_owned(),
                "-fno-omit-frame-pointer".to_owned(),
            ]);
        }
    }
    Ok(compiler_step(compiler, source, args))
}

/// The arguments `cc` resolved for `compiler`, without the target it names.
/// The programs run on the host, so the compiler builds for its own default
/// target; `cc` names Rust's triple instead, and a compiler whose triple
/// differs (Fedora's clang is `x86_64-redhat-linux-gnu`) then looks for its
/// sanitizer runtime in a directory it does not install.
fn host_args(compiler: &cc::Tool) -> Vec<String> {
    compiler
        .args()
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .filter(|arg| !arg.starts_with("--target="))
        .collect()
}

/// Runs `compiler` with `args`, in the environment `cc` resolved for it.
pub(crate) fn compiler_step(compiler: &cc::Tool, source: &Path, args: Vec<String>) -> Step {
    let mut step = Step {
        label: format!("compile {}", source.display()),
        program: compiler.path().display().to_string(),
        args,
        env: Vec::new(),
        unset: Vec::new(),
        directory: None,
    };
    for (key, value) in compiler.get_envs() {
        step = step.with_env(&key.to_string_lossy(), value.to_string_lossy());
    }
    step
}

/// The compiler invocation that builds the C `program` against the oracle,
/// whose compiler and linker flags `program.flags` carries.
pub(crate) fn oracle_compile_step(compiler: &cc::Tool, program: &Program<'_>) -> Step {
    let mut args = host_args(compiler);
    args.extend([
        program.source.display().to_string(),
        "-std=c99".to_owned(),
        "-Werror".to_owned(),
        "-o".to_owned(),
        program.output.display().to_string(),
    ]);
    args.extend(program.flags.iter().cloned());
    compiler_step(compiler, program.source, args)
}

/// Whether a baseline `record` is one the library and an oracle of `build`
/// share: a record both libxmlsec1 builds have, or master's own when the
/// oracle is master, which the library follows. A record of the release only,
/// or master's own against the release, is a divergence the baseline names.
fn shared_with(record: &Value, build: &str) -> bool {
    match record.get("only_in").and_then(Value::as_str) {
        None => true,
        Some(only) => only == "master" && build == "master",
    }
}

/// For each structure recorded once per build, the names of the fields both
/// records give with the same offset and size, in the release's order.
fn common_fields(structs: &[Value]) -> Vec<(&str, Vec<&str>)> {
    let record = |name: &str, build: &str| {
        structs.iter().find(|record| {
            record["name"] == name && record.get("only_in").and_then(Value::as_str) == Some(build)
        })
    };
    let mut common = Vec::new();
    for release in structs
        .iter()
        .filter(|record| record.get("only_in").and_then(Value::as_str) == Some("release"))
    {
        let Some(name) = release["name"].as_str() else {
            continue;
        };
        let Some(master) = record(name, "master") else {
            continue;
        };
        let master_fields = master["fields"].as_array().map_or(&[][..], Vec::as_slice);
        let fields: Vec<&str> = release["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|field| master_fields.contains(field))
            .filter_map(|field| field["name"].as_str())
            .collect();
        if !fields.is_empty() {
            common.push((name, fields));
        }
    }
    common
}

/// A C program printing the size and alignment of every structure of the
/// binary `baseline` the library shares with the `build` oracle, the offset
/// and size of each of its fields, and the value of each enumerator, one per
/// line. Built against the oracle and the library, it compares their layouts
/// under each one's own defines.
pub(crate) fn layout_program(baseline: &str, build: &str) -> Result<String, String> {
    let baseline: Value =
        serde_json::from_str(baseline).map_err(|error| format!("parse baseline: {error}"))?;
    // `private.h` declares the crypto-library function table and is read
    // only by crypto libraries, which define `XMLSEC_PRIVATE`. A deprecated
    // member is still part of the layout: the program measures it without
    // the attribute that warns on its use (`xmlsec.h` defines the marker
    // only when the includer has not).
    let mut lines: Vec<String> = [
        "#define XMLSEC_PRIVATE 1",
        "#define XMLSEC_DEPRECATED_MEMBER",
        "#include <stdio.h>",
        "#include <stddef.h>",
        "#include <stdalign.h>",
        "#include <xmlsec/xmlsec.h>",
    ]
    .map(str::to_owned)
    .into();
    lines.extend(
        LAYOUT_HEADERS
            .iter()
            .map(|header| format!("#include <xmlsec/{header}>")),
    );
    lines.push("int main(void) {".to_owned());
    let structs = baseline["structs"]
        .as_array()
        .ok_or("the baseline has no structs")?;
    // Sizes print as `unsigned long`: the C runtime MinGW links (msvcrt)
    // has no `%zu`.
    for record in structs.iter().filter(|record| shared_with(record, build)) {
        let name = record["name"].as_str().ok_or("a struct without a name")?;
        lines.push(format!(
            "    printf(\"{name} %lu %lu\\n\", (unsigned long)sizeof(struct {name}), \
             (unsigned long)alignof(struct {name}));"
        ));
        for field in record["fields"].as_array().into_iter().flatten() {
            let field = field["name"].as_str().ok_or("a field without a name")?;
            lines.push(format!(
                "    printf(\"{name}.{field} %lu %lu\\n\", \
                 (unsigned long)offsetof(struct {name}, {field}), \
                 (unsigned long)sizeof(((struct {name} *)0)->{field}));"
            ));
        }
    }
    // Against the release, a structure master changed is not compared whole,
    // but its fields both builds record with one offset and size are: the
    // library has master's layout, which agrees with the release there.
    if build == "release" {
        for (name, fields) in common_fields(structs) {
            for field in fields {
                lines.push(format!(
                    "    printf(\"{name}.{field} %lu %lu\\n\", \
                     (unsigned long)offsetof(struct {name}, {field}), \
                     (unsigned long)sizeof(((struct {name} *)0)->{field}));"
                ));
            }
        }
    }
    for record in baseline["enums"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|record| shared_with(record, build))
    {
        for value in record["values"].as_array().into_iter().flatten() {
            let value = value["name"]
                .as_str()
                .ok_or("an enumerator without a name")?;
            lines.push(format!("    printf(\"{value} %d\\n\", (int){value});"));
        }
    }
    lines.extend(["    return 0;".to_owned(), "}".to_owned(), String::new()]);
    let program = lines.join("\n");
    Ok(program)
}

/// The headers the layout program includes: every generic header that
/// declares a structure or enumeration of the baseline.
const LAYOUT_HEADERS: [&str; 14] = [
    "bn.h",
    "buffer.h",
    "keyinfo.h",
    "keys.h",
    "keysdata.h",
    "keysmngr.h",
    "list.h",
    "nodeset.h",
    "private.h",
    "transforms.h",
    "x509.h",
    "xmldsig.h",
    "xmlenc.h",
    "xmltree.h",
];

/// Runs `program` with the library on the loader's search path.
pub(crate) fn program_step(program: &Path, args: &[PathBuf], library: &Library) -> Step {
    let args: Vec<String> = args.iter().map(|arg| arg.display().to_string()).collect();
    let mut step = Step {
        label: format!("run {}", program.display()),
        program: program.display().to_string(),
        args,
        env: Vec::new(),
        unset: Vec::new(),
        // From the repository root, so a program names fixtures by their
        // repository path.
        directory: Some(root()),
    };
    if cfg!(windows) {
        // Windows finds a DLL on PATH; elsewhere the program's rpath names it.
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let mut dirs = vec![library.directory().to_path_buf()];
        dirs.extend(std::env::split_paths(&inherited));
        if let Ok(path) = std::env::join_paths(dirs) {
            step = step.with_env("PATH", path.to_string_lossy());
        }
    }
    step
}

/// Runs an oracle `program` with `args` against the libraries of the oracle
/// under `prefix`: an inherited loader path naming another installation would
/// otherwise take precedence over the program's run path, and libxmlsec1
/// loads its crypto library through ltdl from `LTDL_LIBRARY_PATH`.
pub(crate) fn oracle_program_step(
    program: &Path,
    args: &[PathBuf],
    prefix: &Path,
    library: &Library,
) -> Step {
    let own = prefix.join("lib");
    let mut step = program_step(program, args, library)
        .with_env("LTDL_LIBRARY_PATH", own.display().to_string());
    for variable in ["LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"] {
        let mut dirs = vec![own.clone()];
        if let Some(inherited) = std::env::var_os(variable) {
            dirs.extend(std::env::split_paths(&inherited));
        }
        if let Ok(path) = std::env::join_paths(dirs) {
            step = step.with_env(variable, path.to_string_lossy());
        }
    }
    step
}

/// Runs `step` with its output captured, and fails with that output.
fn checked(runner: &mut impl Run, step: &Step) -> Result<String, Failure> {
    let (status, output) = runner.combined(step)?;
    if status.success() {
        Ok(output)
    } else {
        Err(format!("{} ({}):\n{output}", step.label, describe(status)).into())
    }
}

/// Every function `target`'s headers declare.
fn declarations(target: Target) -> Result<BTreeSet<String>, Failure> {
    let mut names = BTreeSet::new();
    for header in target.headers() {
        let text = std::fs::read_to_string(root().join(header))
            .map_err(|error| format!("read {header}: {error}"))?;
        names.extend(declared(&text));
    }
    Ok(names)
}

pub(crate) fn execute(mode: Mode, runner: &mut impl Run) -> Result<(), Failure> {
    let rustc = match mode {
        Mode::Plain => Step::new("rustc", "rustc", &["-vV"]),
        Mode::Sanitized => Step::new("rustc", "rustc", &["+nightly", "-vV"]),
    };
    let (status, version) = runner.stdout(&rustc)?;
    require(status)?;
    let host = host(&version)?;
    let rustflags = std::env::var("RUSTFLAGS").ok();
    let scratch = tempfile::tempdir().map_err(|error| format!("scratch directory: {error}"))?;
    for &target in targets() {
        qualify(
            target,
            mode,
            &host,
            rustflags.as_deref(),
            scratch.path(),
            runner,
        )?;
    }
    if mode == Mode::Sanitized {
        sanitize_xmlsec1(&host, rustflags.as_deref(), scratch.path(), runner)?;
        require(runner.status(&test_step(&host, rustflags.as_deref()))?)?;
    }
    Ok(())
}

/// Runs the libxmlsec1-compatible library's C programs under the sanitizers;
/// their output is compared with the oracle by `capi --xmlsec1`, here only a
/// sanitizer report or a failing exit fails.
fn sanitize_xmlsec1(
    host: &str,
    rustflags: Option<&str>,
    scratch: &Path,
    runner: &mut impl Run,
) -> Result<(), Failure> {
    let target = Target::Xmlsec1;
    let (status, messages) =
        runner.stdout(&build_step(target, Mode::Sanitized, host, rustflags))?;
    require(status)?;
    let library = library(&messages, target, std::env::consts::DLL_SUFFIX)?;
    let flags = crate::c_package::consumer_defines(&crate::c_package::xmlsec1_manifest()?)?;
    for source in target.sources() {
        let source = root().join(XMLSEC1_CRATE).join(source);
        let compiler = compiler(host, &source)?;
        let name = source
            .file_stem()
            .expect("a source file name")
            .to_string_lossy();
        let output = scratch.join(format!("{name}-sanitized{}", std::env::consts::EXE_SUFFIX));
        let program = Program {
            source: &source,
            output: &output,
            flags: &flags,
        };
        checked(
            runner,
            &compile_step(&compiler, Mode::Sanitized, target, &program, &library)?,
        )?;
        checked(runner, &program_step(&output, &[], &library))?;
        println!("{}: {name}: clean under the sanitizers", target.package());
    }
    Ok(())
}

/// Builds `target`'s library, checks its exports against its headers, and
/// builds and runs its round-trip programs in `scratch`.
fn qualify(
    target: Target,
    mode: Mode,
    host: &str,
    rustflags: Option<&str>,
    scratch: &Path,
    runner: &mut impl Run,
) -> Result<(), Failure> {
    let (status, messages) = runner.stdout(&build_step(target, mode, host, rustflags))?;
    require(status)?;
    let library = library(&messages, target, std::env::consts::DLL_SUFFIX)?;
    if let Some(mismatch) = symbol_mismatch(&declarations(target)?, &exported(&library.shared)?) {
        return Err(format!("{}: {mismatch}", target.package()).into());
    }
    // The programs link the target's library and nothing else.
    let flags: Vec<String> = Vec::new();
    let keys = root().join("tests/fixtures/keys/rsa");
    // Every program receives the RSA recipient's private and public key.
    let key_files = [
        keys.join("rsa-2048-key.pem"),
        keys.join("rsa-2048-pubkey.pem"),
    ];
    for source in target.sources() {
        let source = root().join(target.crate_dir()).join(source);
        let compiler = compiler(host, &source)?;
        let name = source
            .file_stem()
            .expect("a source file name")
            .to_string_lossy();
        let extension = source
            .extension()
            .expect("a source extension")
            .to_string_lossy();
        let output = scratch.join(format!(
            "{}-{name}-{extension}{}",
            target.artifact(),
            std::env::consts::EXE_SUFFIX
        ));
        let program = Program {
            source: &source,
            output: &output,
            flags: &flags,
        };
        checked(
            runner,
            &compile_step(&compiler, mode, target, &program, &library)?,
        )?;
        print!(
            "{}: {}",
            target.package(),
            checked(runner, &program_step(&output, &key_files, &library))?
        );
    }
    Ok(())
}

/// The platform's C or C++ compiler for `source`, with warnings as errors.
pub(crate) fn compiler(host: &str, source: &Path) -> Result<cc::Tool, Failure> {
    Ok(cc::Build::new()
        .target(host)
        .host(host)
        .opt_level(0)
        .debug(false)
        .cargo_metadata(false)
        .cpp(
            source
                .extension()
                .is_some_and(|extension| extension == "cpp"),
        )
        .warnings(true)
        .extra_warnings(true)
        .try_get_compiler()
        .map_err(|error| format!("C compiler: {error}"))?)
}

/// The oracle's compiler and linker flags, with its library directory on
/// the program's run path.
fn oracle_flags(runner: &mut impl Run, prefix: &Path) -> Result<Vec<String>, Failure> {
    let step = Step::new(
        "oracle flags",
        "pkg-config",
        &["--cflags", "--libs", XMLSEC1],
    )
    .with_env(
        "PKG_CONFIG_PATH",
        prefix.join("lib/pkgconfig").display().to_string(),
    );
    let (status, flags) = runner.stdout(&step)?;
    require(status)?;
    let mut flags: Vec<String> = flags.split_whitespace().map(str::to_owned).collect();
    flags.push(format!("-Wl,-rpath,{}", prefix.join("lib").display()));
    Ok(flags)
}

/// Exported variables starting with `prefix` that `header` declares:
/// `XMLSEC_EXPORT_VAR <type> name[];` or `... name;`.
pub(crate) fn declared_variables(header: &str, prefix: &str) -> BTreeSet<String> {
    let identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    header
        .lines()
        .filter(|line| line.trim_start().starts_with("XMLSEC_EXPORT_VAR"))
        .filter_map(|line| {
            let end = line.find(['[', ';'])?;
            let before = line[..end].trim_end();
            let start = before
                .rfind(|c: char| !identifier(c))
                .map_or(0, |at| at + 1);
            let name = &before[start..];
            name.starts_with(prefix).then(|| name.to_owned())
        })
        .collect()
}

/// Every function and variable the libxmlsec1-compatible headers declare,
/// libxmlsec1's and the library's own.
fn xmlsec1_declarations() -> Result<BTreeSet<String>, Failure> {
    let directory = root().join(XMLSEC1_CRATE).join("include/xmlsec");
    let mut names = BTreeSet::new();
    for entry in std::fs::read_dir(&directory)
        .map_err(|error| format!("read {}: {error}", directory.display()))?
    {
        let path = entry
            .map_err(|error| format!("read {}: {error}", directory.display()))?
            .path();
        if path.extension().is_some_and(|extension| extension == "h") {
            let text = std::fs::read_to_string(&path)
                .map_err(|error| format!("read {}: {error}", path.display()))?;
            names.extend(declared_with(&text, "xmlSec"));
            names.extend(declared_variables(&text, "xmlSec"));
            // The library's own additions (`xs_*.h`) use its `xs` prefix.
            names.extend(declared(&text));
        }
    }
    Ok(names)
}

/// Runs `step` and returns its standard output, failing with its combined
/// output. Diagnostics on standard error are libxmlsec1's error reports,
/// which are not compared.
fn standard_output(runner: &mut impl Run, step: &Step) -> Result<String, Failure> {
    let (status, output) = runner.stdout(step)?;
    if status.success() {
        Ok(output)
    } else {
        Err(format!("{} ({}):\n{output}", step.label, describe(status)).into())
    }
}

/// What building one program against the oracle and the library needs: the
/// library, the oracle's prefix, where the builds go, each side's flags
/// (ours, the oracle's) and the oracle's build.
struct ProgramPair<'a> {
    host: &'a str,
    library: &'a Library,
    prefix: &'a Path,
    scratch: &'a Path,
    flags: (&'a [String], &'a [String]),
    /// The build the oracle is, as messages name it.
    build: &'a str,
    /// The build whose behavior the oracle is compared for (`xmlsec1_headers::compared_as`).
    compared: &'a str,
}

impl ProgramPair<'_> {
    /// Builds and runs `source` against both and returns the number of lines
    /// both print alike, or the message naming the failure or the first
    /// difference.
    fn compare(&self, source: &Path, runner: &mut impl Run) -> Result<usize, String> {
        let target = Target::Xmlsec1;
        let named = |failure: Failure| format!("{}: {}", source.display(), failure.message);
        let compiler = compiler(self.host, source).map_err(named)?;
        let name = source
            .file_stem()
            .expect("a source file name")
            .to_string_lossy();
        let mine = self
            .scratch
            .join(format!("{name}-ours{}", std::env::consts::EXE_SUFFIX));
        let theirs = self
            .scratch
            .join(format!("{name}-oracle{}", std::env::consts::EXE_SUFFIX));
        let (ours, oracle) = self.flags;
        let program = Program {
            source,
            output: &mine,
            flags: ours,
        };
        let step = compile_step(&compiler, Mode::Plain, target, &program, self.library)
            .map_err(|error| format!("{}: {error}", source.display()))?;
        checked(runner, &step).map_err(named)?;
        let program = Program {
            source,
            output: &theirs,
            flags: oracle,
        };
        checked(runner, &oracle_compile_step(&compiler, &program)).map_err(named)?;
        // Each side writes what it signs into a directory of its own, its
        // only argument, which the other side then reads back.
        let (their_documents, my_documents) = (
            self.scratch.join(format!("{name}-oracle.signed")),
            self.scratch.join(format!("{name}-ours.signed")),
        );
        for directory in [&their_documents, &my_documents] {
            fresh_directory(directory).map_err(|error| format!("{}: {error}", source.display()))?;
        }
        let expected = standard_output(
            runner,
            &oracle_program_step(
                &theirs,
                std::slice::from_ref(&their_documents),
                self.prefix,
                self.library,
            ),
        )
        .map_err(named)?;
        let printed = standard_output(
            runner,
            &program_step(&mine, std::slice::from_ref(&my_documents), self.library),
        )
        .map_err(named)?;
        let mut lines = self.agree(source, &name, "", &expected, &printed)?;
        // A side that writes nothing has nothing to exchange, as the release
        // oracle for master-only methods; a side that fails to write what it
        // signs has already failed its own run.
        if has_entries(&my_documents) && has_entries(&their_documents) {
            // What one library signed, the other verifies: run with `verify`
            // and the other side's directory, both must print the same.
            let verify = PathBuf::from(VERIFY_ARGUMENT);
            let expected = standard_output(
                runner,
                &oracle_program_step(
                    &theirs,
                    &[verify.clone(), my_documents],
                    self.prefix,
                    self.library,
                ),
            )
            .map_err(named)?;
            let printed = standard_output(
                runner,
                &program_step(&mine, &[verify, their_documents], self.library),
            )
            .map_err(named)?;
            lines += self.agree(source, &name, ".verify", &expected, &printed)?;
        }
        Ok(lines)
    }

    /// The number of lines both sides printed alike when the oracle's
    /// `expected` output and the library's `printed` one agree, or the first
    /// difference; the outputs of a pass are kept under `name` and `pass`.
    fn agree(
        &self,
        source: &Path,
        name: &str,
        pass: &str,
        expected: &str,
        printed: &str,
    ) -> Result<usize, String> {
        let actual = shared_output(printed, self.compared)
            .map_err(|error| format!("{}: {error}", source.display()))?;
        let kept = keep_outputs(&format!("{name}{pass}"), expected, &actual);
        if let Some(difference) = first_difference(expected, &actual) {
            return Err(format!(
                "{}: {} prints differently from libxmlsec1 {}: {difference}{kept}",
                Target::Xmlsec1.package(),
                source.display(),
                self.build
            ));
        }
        Ok(actual.lines().count())
    }
}

/// The first argument that runs a program on the documents the other side
/// signed, in the directory its second argument names.
const VERIFY_ARGUMENT: &str = "verify";

/// `directory`, emptied of what an earlier run left there.
fn fresh_directory(directory: &Path) -> Result<(), String> {
    if directory.exists() {
        std::fs::remove_dir_all(directory)
            .map_err(|error| format!("remove {}: {error}", directory.display()))?;
    }
    std::fs::create_dir_all(directory)
        .map_err(|error| format!("create {}: {error}", directory.display()))
}

/// Whether `directory` holds anything.
fn has_entries(directory: &Path) -> bool {
    std::fs::read_dir(directory).is_ok_and(|mut entries| entries.next().is_some())
}

/// Every export of the libxmlsec1-compatible `library` is declared: a
/// libxmlsec1 function by its headers, and any clean C API function its
/// dependencies bring along by the clean headers. A libxmlsec1 declaration
/// without an implementation fails a consumer at link time under its own name.
fn require_declared_exports(library: &Library) -> Result<(), Failure> {
    let target = Target::Xmlsec1;
    let mut declared = xmlsec1_declarations()?;
    declared.extend(declarations(target)?);
    let exported = self::exported(&library.shared)?;
    let undeclared: Vec<&String> = exported.difference(&declared).collect();
    if undeclared.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{}: exported but not declared: {undeclared:?}",
            target.package()
        )
        .into())
    }
}

/// Builds the libxmlsec1-compatible library, checks its exports, and builds
/// each program against the oracle under `prefix` and against the library,
/// requiring both to print the same.
fn qualify_xmlsec1(
    host: &str,
    rustflags: Option<&str>,
    prefix: &Path,
    scratch: &Path,
    runner: &mut impl Run,
) -> Result<(), Failure> {
    let target = Target::Xmlsec1;
    let (status, messages) = runner.stdout(&build_step(target, Mode::Plain, host, rustflags))?;
    require(status)?;
    let library = library(&messages, target, std::env::consts::DLL_SUFFIX)?;
    require_declared_exports(&library)?;
    let ours = crate::c_package::consumer_defines(&crate::c_package::xmlsec1_manifest()?)?;
    let plain_oracle = oracle_flags(runner, prefix)?;
    let mut oracle = plain_oracle.clone();
    // The same programs, with their tree calls mapped onto the oracle's
    // libxml2 by their shared `tree.h`.
    oracle.extend([
        "-DXS_ORACLE".to_owned(),
        format!("-I{}", root().join(XMLSEC1_CRATE).join("tests/c").display()),
    ]);
    let build = crate::xmlsec1_headers::installed_build(prefix)?;
    let ledger = std::fs::read_to_string(root().join(crate::xmlsec1_headers::LEDGER))
        .map_err(|error| format!("read {}: {error}", crate::xmlsec1_headers::LEDGER))?;
    let compared = crate::xmlsec1_headers::compared_as(&build, &ledger)?;
    if compared == "release" {
        // Against the release the programs leave out what master changed.
        oracle.push(RELEASE_DEFINE.to_owned());
    }
    let mut differing = Vec::new();
    let baseline = std::fs::read_to_string(root().join(ABI_BASELINE))
        .map_err(|error| format!("read {ABI_BASELINE}: {error}"))?;
    let layout = scratch.join("layout.c");
    std::fs::write(&layout, layout_program(&baseline, compared)?)
        .map_err(|error| format!("write {}: {error}", layout.display()))?;
    let mut sources = vec![layout];
    sources.extend(
        target
            .sources()
            .iter()
            .map(|source| root().join(XMLSEC1_CRATE).join(source)),
    );
    let pair = ProgramPair {
        host,
        library: &library,
        prefix,
        scratch,
        flags: (&ours, &oracle),
        build: &build,
        compared,
    };
    for source in &sources {
        // Every program runs, a failure on either side included, so one pass
        // names every difference.
        match pair.compare(source, runner) {
            Ok(lines) => println!(
                "{}: {}: {lines} lines as libxmlsec1 {build} prints them",
                target.package(),
                source
                    .file_stem()
                    .expect("a source file name")
                    .to_string_lossy()
            ),
            Err(message) => differing.push(message),
        }
    }
    if !differing.is_empty() {
        return Err(differing.join("\n").into());
    }
    // The release's examples call functions master deprecated, which the
    // library's headers mark as master does: the warning stays, it is not an
    // error. An MSVC build passes on only the defines of these flags.
    let mut ours_examples = ours.clone();
    if compared == "release" {
        ours_examples.push("-Wno-error=deprecated-declarations".to_owned());
    }
    examples::qualify(
        host,
        prefix,
        &library,
        &examples::Flags {
            ours: &ours_examples,
            oracle: &plain_oracle,
        },
        compared,
        scratch,
        runner,
    )
}

/// The define a program is built with against a release oracle: it leaves
/// out the scenarios whose behavior libxmlsec1 master changed since its
/// newest release (`XS_MASTER_BEHAVIOR` in the programs' `tree.h`).
const RELEASE_DEFINE: &str = "-DXS_ORACLE_RELEASE";

/// What a program prints only for behavior master changed: a line starting
/// with this tag, or every line from `master: {` through `master: }`. The
/// library and a master oracle print them, a release oracle does not.
const MASTER_TAG: &str = "master: ";
const MASTER_OPEN: &str = "master: {";
const MASTER_CLOSE: &str = "master: }";

/// The output of a program built against the library that an oracle of
/// `build` prints too: against the release, without the lines of behavior
/// master changed, which the library follows.
pub(crate) fn shared_output(output: &str, build: &str) -> Result<String, String> {
    if build != "release" {
        return Ok(output.to_owned());
    }
    let mut depth = 0_usize;
    let mut shared = String::with_capacity(output.len());
    for line in output.split_inclusive('\n') {
        let text = line.trim_end_matches(['\r', '\n']);
        if text == MASTER_OPEN {
            depth += 1;
        } else if text == MASTER_CLOSE {
            depth = depth
                .checked_sub(1)
                .ok_or("a master block closes that never opened")?;
        } else if depth == 0 && !line.starts_with(MASTER_TAG) {
            shared.push_str(line);
        }
    }
    if depth == 0 {
        Ok(shared)
    } else {
        Err("a master block never closes".into())
    }
}

/// Keeps both outputs of the program `name` under `target/capi-xmlsec1`, so
/// a difference, or what an agreeing program printed, can be read whole; the
/// note naming them, or why they were not kept.
fn keep_outputs(name: &str, expected: &str, actual: &str) -> String {
    let directory = root().join("target/capi-xmlsec1");
    let oracle = directory.join(format!("{name}.oracle.txt"));
    let ours = directory.join(format!("{name}.ours.txt"));
    let kept = std::fs::create_dir_all(&directory)
        .and_then(|()| std::fs::write(&oracle, expected))
        .and_then(|()| std::fs::write(&ours, actual));
    match kept {
        Ok(()) => format!(
            "; outputs kept in {} and {}",
            oracle.display(),
            ours.display()
        ),
        Err(error) => format!("; the outputs could not be kept: {error}"),
    }
}

/// The first line where `actual` differs from `expected`, described.
pub(crate) fn first_difference(expected: &str, actual: &str) -> Option<String> {
    let mut expected_lines = expected.lines();
    let mut actual_lines = actual.lines();
    for number in 1.. {
        match (expected_lines.next(), actual_lines.next()) {
            (None, None) => return None,
            (left, right) if left == right => {}
            (left, right) => {
                return Some(format!(
                    "line {number}: libxmlsec1 {left:?}, ours {right:?}"
                ));
            }
        }
    }
    None
}

/// `capi --xmlsec1`: the differential qualification against the oracle.
fn execute_xmlsec1(runner: &mut impl Run) -> Result<(), Failure> {
    let prefix = std::env::var_os("XMLSEC1_PREFIX")
        .map(PathBuf::from)
        .ok_or("capi --xmlsec1 needs XMLSEC1_PREFIX naming the installed libxmlsec1 oracle")?;
    let (status, version) = runner.stdout(&Step::new("rustc", "rustc", &["-vV"]))?;
    require(status)?;
    let host = host(&version)?;
    let rustflags = std::env::var("RUSTFLAGS").ok();
    let scratch = tempfile::tempdir().map_err(|error| format!("scratch directory: {error}"))?;
    qualify_xmlsec1(&host, rustflags.as_deref(), &prefix, scratch.path(), runner)
}

/// The options of `capi --abi`: `--generate` and `--target <triple>`, in any
/// order, each at most once.
pub(crate) fn abi_options(args: impl Iterator<Item = String>) -> Option<abi::Options> {
    let mut options = abi::Options {
        generate: false,
        target: None,
    };
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--generate" if !options.generate => options.generate = true,
            "--target" if options.target.is_none() => options.target = Some(args.next()?),
            _ => return None,
        }
    }
    Some(options)
}

const USAGE: &str =
    "usage: xml-sec-tools capi [--sanitize | --xmlsec1 | --abi [--generate] [--target <triple>]]";

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let first = args.next();
    if first.as_deref() == Some("--abi") {
        let options = abi_options(args).ok_or_else(|| Failure {
            code: 2,
            message: USAGE.into(),
        })?;
        return abi::execute(&options, &mut System);
    }
    let mode = match (first.as_deref(), args.next()) {
        (None, None) => Mode::Plain,
        // Elsewhere the Rust and C toolchains each load their own dynamic
        // sanitizer runtime into one process; Linux links one, into the program.
        (Some("--sanitize"), None) if cfg!(target_os = "linux") => Mode::Sanitized,
        (Some("--sanitize"), None) => {
            return Err("sanitized C ABI qualification runs on Linux".into());
        }
        (Some("--xmlsec1"), None) => return execute_xmlsec1(&mut System),
        _ => {
            return Err(Failure {
                code: 2,
                message: USAGE.into(),
            });
        }
    };
    execute(mode, &mut System)
}
