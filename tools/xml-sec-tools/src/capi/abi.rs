//! `capi --abi [--generate] [--target <triple>]`: the libxmlsec1-compatible
//! library's own ABI on the tuple the command runs on. The shared library's
//! exports (every name, each declared by the headers), the layouts and
//! enumerator values of the libxmlsec1 baseline measured through our headers,
//! the version macros and checks, and every klass identity are written to
//! `compatibility/xml-sec-xmlsec1-abi-<tuple>.json`. The same probe programs
//! are linked against the static library and must print the same. Without
//! `--generate` the snapshot must equal the committed one.

use super::{
    ABI_BASELINE, Library, Mode, Program, Target, XMLSEC1_CRATE, checked, compile_step, compiler,
    compiler_step, declarations, declared_variables, host, host_args, is_archive, layout_program,
    library, program_step, standard_output, template_defines, xmlsec1_declarations,
};
use crate::repo::{Failure, Run, Step, require, root};
use object::{
    BinaryFormat, ExportTarget, NameOrOrdinal, Object as _, ObjectSection as _, ObjectSymbol as _,
    SectionKind, SymbolKind, SymbolScope,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// What `capi --abi` does on its tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Options {
    /// Writes the snapshot instead of comparing it.
    pub(crate) generate: bool,
    /// The Rust target the library and the programs are built for; the host
    /// when absent. The programs run on the host, so it is a target the
    /// host executes (`i686` on `x86_64` Linux, MinGW on Windows).
    pub(crate) target: Option<String>,
}

/// The snapshot name of the target `triple`: operating system, architecture
/// and, where one platform has several, the compiler ABI. GCC and Clang
/// share the Linux ABI; MSVC and MinGW are two Windows ABIs.
pub(crate) fn tuple_name(triple: &str) -> Result<String, String> {
    let parts: Vec<&str> = triple.split('-').collect();
    let architecture = parts.first().copied().filter(|part| !part.is_empty());
    let unsupported = || format!("no ABI tuple for target {triple}");
    let architecture = architecture.ok_or_else(unsupported)?;
    let environment = || parts.last().copied().filter(|_| parts.len() >= 3);
    if triple.contains("-apple-darwin") {
        return Ok(format!("macos-{architecture}"));
    }
    let os = if triple.contains("-linux") {
        "linux"
    } else if triple.contains("-windows") {
        "windows"
    } else {
        return Err(unsupported());
    };
    let environment = environment().ok_or_else(unsupported)?;
    Ok(format!("{os}-{architecture}-{environment}"))
}

/// The committed snapshot of `tuple`, relative to the repository.
pub(crate) fn snapshot_path(tuple: &str) -> String {
    format!("compatibility/xml-sec-xmlsec1-abi-{tuple}.json")
}

/// One export of the shared library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Export {
    pub(crate) name: String,
    pub(crate) function: bool,
    /// The object size where the format records it (ELF data objects).
    pub(crate) size: Option<u64>,
}

/// Every export of the shared library at `path`, sorted by name.
pub(crate) fn exports(path: &Path) -> Result<Vec<Export>, String> {
    let data = std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let file = object::File::parse(&*data)
        .map_err(|error| format!("parse {}: {error}", path.display()))?;
    let mut exports = match file.format() {
        BinaryFormat::Pe => pe_exports(&file),
        BinaryFormat::Elf | BinaryFormat::MachO => symbol_exports(&file),
        other => Err(format!("unsupported library format {other:?}")),
    }
    .map_err(|error| format!("{}: {error}", path.display()))?;
    exports.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(exports)
}

/// ELF exports from the dynamic table, Mach-O ones from the symbol table.
fn symbol_exports(file: &object::File<'_>) -> Result<Vec<Export>, String> {
    let elf = file.format() == BinaryFormat::Elf;
    let table = if elf {
        file.dynamic_symbols()
    } else {
        file.symbols()
    };
    let mut exports = Vec::new();
    for symbol in table {
        if !symbol.is_definition() || symbol.scope() != SymbolScope::Dynamic {
            continue;
        }
        let raw = symbol.name().map_err(|error| error.to_string())?;
        // Mach-O prefixes C names with an underscore.
        let name = if elf {
            raw
        } else {
            raw.strip_prefix('_').unwrap_or(raw)
        };
        let function = match symbol.kind() {
            SymbolKind::Text => true,
            SymbolKind::Data => false,
            other => return Err(format!("export {name} has unexpected kind {other:?}")),
        };
        exports.push(Export {
            name: name.to_owned(),
            function,
            size: (elf && !function).then(|| symbol.size()),
        });
    }
    Ok(exports)
}

/// PE exports, a function when its address lies in an executable section.
fn pe_exports(file: &object::File<'_>) -> Result<Vec<Export>, String> {
    let mut exports = Vec::new();
    for export in file.exports().map_err(|error| error.to_string())? {
        let export = export.map_err(|error| error.to_string())?;
        let NameOrOrdinal::Name(name) = export.name() else {
            return Err("an export without a name".into());
        };
        let name = String::from_utf8_lossy(name).into_owned();
        let ExportTarget::Address { address } = export.target() else {
            return Err(format!("export {name} is not an address in the image"));
        };
        let section = file
            .sections()
            .find(|section| {
                let start = section.address();
                address >= start && address - start < section.size()
            })
            .ok_or_else(|| format!("export {name} lies in no section"))?;
        exports.push(Export {
            name,
            function: section.kind() == SectionKind::Text,
            size: None,
        });
    }
    Ok(exports)
}

/// The layout program of `baseline`, beginning with the tuple's data model.
pub(crate) fn abi_layout_program(baseline: &str) -> Result<String, String> {
    let program = layout_program(baseline)?;
    let mut model = String::new();
    for (label, ty) in [
        ("pointer", "void *"),
        ("long", "long"),
        ("size_t", "size_t"),
        ("time_t", "time_t"),
    ] {
        writeln!(
            model,
            "    printf(\"data-model {label} %lu\\n\", (unsigned long)sizeof({ty}));"
        )
        .expect("writing to a String cannot fail");
    }
    let main = "int main(void) {\n";
    let at = program.find(main).ok_or("the layout program has no main")? + main.len();
    Ok(format!(
        "#include <time.h>\n{}{model}{}",
        &program[..at],
        &program[at..]
    ))
}

/// A program printing the library's version, its version checks and every
/// klass identity `exports` names: a klass getter returns the same klass on
/// every call, and the klass's size fields and name (or a list klass's name)
/// are its observable identity. Getters are declared here, not taken from the
/// headers, so every exported one is called whatever the build's defines.
/// Each exported string (a data export `strings` declares as one) is recorded
/// with its storage size and value: PE and Mach-O exports carry no object
/// size, so the program measures what every format can.
pub(crate) fn probe_program(exports: &[Export], strings: &BTreeSet<String>) -> String {
    let getters: Vec<&str> = exports
        .iter()
        .filter(|export| {
            export.function
                && export.name.starts_with("xmlSec")
                && export.name.ends_with("GetKlass")
        })
        .map(|export| export.name.as_str())
        .collect();
    let data: Vec<&str> = exports
        .iter()
        .filter(|export| !export.function && strings.contains(&export.name))
        .map(|export| export.name.as_str())
        .collect();
    let mut lines: Vec<String> = [
        "#include <stdio.h>",
        "#include <stddef.h>",
        "#include <string.h>",
        "#include <xmlsec/version.h>",
        "/* A DLL's data is reached through its import, which MSVC must be told. */",
        "#if defined(_WIN32) && !defined(XMLSEC_STATIC)",
        "#define ABI_IMPORT __declspec(dllimport)",
        "#else",
        "#define ABI_IMPORT",
        "#endif",
        "/* The leading fields of a transform, key data or store klass. */",
        "struct abi_klass { size_t klassSize; size_t objSize; const char *name; };",
        "/* The leading field of a list klass. */",
        "struct abi_list_klass { const char *name; };",
        "int xmlSecInit(void);",
        "int xmlSecShutdown(void);",
        "const unsigned char *xmlSecGetDefaultCrypto(void);",
        "int xmlSecCryptoDLLoadLibrary(const unsigned char *crypto);",
        "int xmlSecCryptoAppInit(const char *config);",
        "int xmlSecCryptoInit(void);",
        "int xmlSecCheckVersionExt(int major, int minor, int subminor, int mode);",
        "/* Only the null callback is passed, which disables reporting. */",
        "void xmlSecErrorsSetCallback(void (*callback)(void));",
    ]
    .map(str::to_owned)
    .into();
    lines.extend(
        [
            "/* Writes the octets of the NUL-terminated `s` as hex. */",
            "static void abi_hex(const unsigned char *s) {",
            "    for (; *s != 0; ++s) printf(\"%02x\", (unsigned int)*s);",
            "}",
        ]
        .map(str::to_owned),
    );
    for name in &data {
        lines.push(format!("ABI_IMPORT extern const unsigned char {name}[];"));
    }
    for getter in &getters {
        let klass = if getter.ends_with("ListGetKlass") {
            "abi_list_klass"
        } else {
            "abi_klass"
        };
        lines.push(format!("const struct {klass} *{getter}(void);"));
    }
    lines.extend(
        [
            "int main(void) {",
            "    printf(\"version %d.%d.%d %s\\n\", XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR, \
             XMLSEC_VERSION_SUBMINOR, XMLSEC_VERSION);",
            "    printf(\"init %d\\n\", xmlSecInit());",
            "    /* A getter the provider lacks reports its failure; the null it \
             returns is what is recorded. */",
            "    xmlSecErrorsSetCallback(NULL);",
            // One call per statement: C leaves the order in which a call's
            // arguments are evaluated unspecified, and MSVC evaluates them
            // right to left.
            "    {",
            "        int loaded = xmlSecCryptoDLLoadLibrary(xmlSecGetDefaultCrypto());",
            "        int app = xmlSecCryptoAppInit(NULL);",
            "        int crypto = xmlSecCryptoInit();",
            "        int exact = xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, \
             XMLSEC_VERSION_MINOR, XMLSEC_VERSION_SUBMINOR, 0);",
            "        int abi = xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, \
             XMLSEC_VERSION_MINOR, XMLSEC_VERSION_SUBMINOR, 1);",
            "        printf(\"crypto %d %d %d\\n\", loaded, app, crypto);",
            "        printf(\"check exact %d abi %d\\n\", exact, abi);",
            "    }",
        ]
        .map(str::to_owned),
    );
    lines.extend(getters.iter().flat_map(|getter| klass_probe(getter)));
    lines.extend(data.iter().map(|name| string_probe(name)));
    lines.extend(
        [
            "    printf(\"shutdown %d\\n\", xmlSecShutdown());",
            "    return 0;",
            "}",
            "",
        ]
        .map(str::to_owned),
    );
    lines.join("\n")
}

/// The statement recording the exported string `name`: its storage size
/// (length and NUL) and its value as hex, so a line feed or carriage return
/// in it (`xmlSecStringLF`) neither splits the record nor reads like another.
///
/// An array that grew past its NUL with the same value does not show here,
/// and needs not: the headers declare these arrays without a size, so no
/// consumer can read their extent, and the only mechanism that copies it, an
/// ELF copy relocation, takes the ELF symbol size the snapshot records from
/// the export table. PE and Mach-O import data through a pointer.
fn string_probe(name: &str) -> String {
    format!(
        "    printf(\"{name} size=%lu value=\", \
         (unsigned long)strlen((const char *){name}) + 1); abi_hex({name}); printf(\"\\n\");"
    )
}

/// The statements recording the klass `getter` returns: null, or whether a
/// second call returns the same klass, with its sizes and name (a list
/// klass begins with its name).
fn klass_probe(getter: &str) -> [String; 4] {
    let (declaration, report) = if getter.ends_with("ListGetKlass") {
        (
            format!("        const struct abi_list_klass *k = {getter}();"),
            format!(
                "        if (k == NULL) printf(\"{getter} null\\n\"); else printf(\"{getter} same=%d \
                 name=%s\\n\", k == {getter}(), k->name);"
            ),
        )
    } else {
        (
            format!("        const struct abi_klass *k = {getter}();"),
            format!(
                "        if (k == NULL) printf(\"{getter} null\\n\"); else printf(\"{getter} same=%d \
                 klassSize=%lu objSize=%lu name=%s\\n\", k == {getter}(), \
                 (unsigned long)k->klassSize, (unsigned long)k->objSize, k->name);"
            ),
        )
    };
    ["    {".to_owned(), declaration, report, "    }".to_owned()]
}

/// The snapshot of a tuple: its name, the library's format and architecture,
/// its exports, and what the programs printed.
pub(crate) fn snapshot(
    tuple: &str,
    shared: &Path,
    exports: &[Export],
    layout: &str,
    probes: &str,
) -> Result<String, String> {
    let data =
        std::fs::read(shared).map_err(|error| format!("read {}: {error}", shared.display()))?;
    let file = object::File::parse(&*data)
        .map_err(|error| format!("parse {}: {error}", shared.display()))?;
    let exports: Vec<Value> = exports
        .iter()
        .map(|export| {
            let mut record = json!({
                "name": export.name,
                "kind": if export.function { "function" } else { "data" },
            });
            if let Some(size) = export.size {
                record["size"] = json!(size);
            }
            record
        })
        .collect();
    let lines = |text: &str| text.lines().map(str::to_owned).collect::<Vec<_>>();
    let snapshot = json!({
        "schema_version": 1,
        "generated_by": "xml-sec-tools capi --abi",
        "tuple": {
            "name": tuple,
            "object_format": format!("{:?}", file.format()).to_lowercase(),
            "architecture": format!("{:?}", file.architecture()).to_lowercase(),
        },
        "exports": exports,
        "layout": lines(layout),
        "probes": lines(probes),
    });
    let mut text = serde_json::to_string_pretty(&snapshot).map_err(|error| error.to_string())?;
    text.push('\n');
    Ok(text)
}

/// The exports no header declares.
pub(crate) fn undeclared<'a>(
    exports: &'a [Export],
    declared: &std::collections::BTreeSet<String>,
) -> Vec<&'a str> {
    exports
        .iter()
        .map(|export| export.name.as_str())
        .filter(|name| !declared.contains(*name))
        .collect()
}

/// `cargo` arguments that build for `target` when it is not the host.
fn target_args<'a>(target: &'a str, host: &str) -> Vec<&'a str> {
    if target == host {
        Vec::new()
    } else {
        vec!["--target", target]
    }
}

/// The build of the static library, printing the native libraries a program
/// linking it needs.
pub(crate) fn static_build_step(target: &str, host: &str) -> Step {
    let mut args = vec![
        "rustc",
        "-p",
        Target::Xmlsec1.package(),
        "--lib",
        "--crate-type",
        "staticlib",
        "--features",
        "legacy-algorithms",
        "--message-format=json-render-diagnostics",
        // The libraries are read from the rendered note, which colour would
        // end with an escape sequence glued to the last name.
        "--color=never",
    ];
    args.extend(target_args(target, host));
    args.extend(["--", "--print", "native-static-libs"]);
    Step::new("build static library", "cargo", &args)
}

/// The static library and the native libraries a program linking it needs,
/// as rustc prints them for the crate.
fn static_library(
    runner: &mut impl Run,
    target: &str,
    host: &str,
) -> Result<(PathBuf, Vec<String>), Failure> {
    let output = checked(runner, &static_build_step(target, host))?;
    let archive = library_archive(&output)?;
    let native = native_libraries(&output)?;
    Ok((archive, native))
}

/// The static library cargo reported in `output`.
fn library_archive(output: &str) -> Result<PathBuf, String> {
    for line in output.lines() {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if message["reason"] != "compiler-artifact"
            || message["target"]["name"] != Target::Xmlsec1.artifact()
        {
            continue;
        }
        let found = message["filenames"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(PathBuf::from)
            .find(|path| is_archive(path));
        if let Some(found) = found {
            return Ok(found);
        }
    }
    Err("cargo reported no static library".into())
}

/// The native libraries rustc's `native-static-libs` note names.
pub(crate) fn native_libraries(output: &str) -> Result<Vec<String>, String> {
    output
        .lines()
        .find_map(|line| line.split_once("native-static-libs:").map(|(_, libs)| libs))
        .map(|libs| libs.split_whitespace().map(str::to_owned).collect())
        .ok_or_else(|| "rustc printed no native-static-libs".into())
}

/// Builds `program` against the static library `archive` and the native
/// libraries it needs.
fn static_compile_step(
    compiler: &cc::Tool,
    program: &Program<'_>,
    archive: &Path,
    native: &[String],
) -> Step {
    let target = Target::Xmlsec1;
    let mut args = host_args(compiler);
    args.push(program.source.display().to_string());
    if compiler.is_like_msvc() {
        args.extend(
            target
                .includes()
                .into_iter()
                .map(|include| format!("/I{include}")),
        );
        args.extend(
            program
                .flags
                .iter()
                .filter_map(|flag| flag.strip_prefix("-D").map(|define| format!("/D{define}"))),
        );
        args.extend([
            "/std:c11".to_owned(),
            "/WX".to_owned(),
            format!("/Fe{}", program.output.display()),
            format!(
                "/Fo{}\\",
                program.output.parent().expect("output directory").display()
            ),
            "/link".to_owned(),
            archive.display().to_string(),
        ]);
        args.extend(native.iter().cloned());
    } else {
        for include in target.includes() {
            args.extend(["-I".to_owned(), include]);
        }
        args.extend(program.flags.iter().cloned());
        args.extend([
            "-std=c99".to_owned(),
            "-Werror".to_owned(),
            "-o".to_owned(),
            program.output.display().to_string(),
            archive.display().to_string(),
        ]);
        args.extend(native.iter().cloned());
    }
    compiler_step(compiler, program.source, args)
}

/// What one probe program printed, linked against the shared and against the
/// static library; both must agree.
fn measure(
    runner: &mut impl Run,
    source: &Path,
    (shared, archive, native): (&Library, &Path, &[String]),
    (defines, static_defines): (&[String], &[String]),
    target: &str,
    scratch: &Path,
) -> Result<String, Failure> {
    let compiler = compiler(target, source)?;
    let name = source.file_stem().expect("a source name").to_string_lossy();
    let dynamic = scratch.join(format!("{name}-shared{}", std::env::consts::EXE_SUFFIX));
    checked(
        runner,
        &compile_step(
            &compiler,
            Mode::Plain,
            Target::Xmlsec1,
            &Program {
                source,
                output: &dynamic,
                flags: defines,
            },
            shared,
        )?,
    )?;
    let linked = standard_output(runner, &program_step(&dynamic, &[], shared))?;
    let fixed = scratch.join(format!("{name}-static{}", std::env::consts::EXE_SUFFIX));
    checked(
        runner,
        &static_compile_step(
            &compiler,
            &Program {
                source,
                output: &fixed,
                flags: static_defines,
            },
            archive,
            native,
        ),
    )?;
    let included = standard_output(runner, &program_step(&fixed, &[], shared))?;
    if let Some(difference) = line_difference(("shared", &linked), ("static", &included)) {
        return Err(
            format!("{name} prints differently against the static library: {difference}").into(),
        );
    }
    Ok(linked)
}

pub(crate) fn execute(options: &Options, runner: &mut impl Run) -> Result<(), Failure> {
    let (status, version) = runner.stdout(&Step::new("rustc", "rustc", &["-vV"]))?;
    require(status)?;
    let host = host(&version)?;
    let target = options.target.clone().unwrap_or_else(|| host.clone());
    let tuple = tuple_name(&target)?;
    let mut args = vec![
        "build",
        "-p",
        Target::Xmlsec1.package(),
        "--lib",
        "--features",
        "legacy-algorithms",
        "--message-format=json-render-diagnostics",
    ];
    args.extend(target_args(&target, &host));
    let (status, messages) = runner.stdout(&Step::new("build library", "cargo", &args))?;
    require(status)?;
    let suffix = if target.contains("-windows") {
        ".dll"
    } else if target.contains("-apple-darwin") {
        ".dylib"
    } else {
        ".so"
    };
    let shared = library(&messages, Target::Xmlsec1, suffix)?;
    let exports = exports(&shared.shared)?;
    let mut declared = xmlsec1_declarations()?;
    declared.extend(declarations(Target::Xmlsec1)?);
    let undeclared = undeclared(&exports, &declared);
    if !undeclared.is_empty() {
        return Err(format!("exported but not declared: {undeclared:?}").into());
    }
    let (archive, native) = static_library(runner, &target, &host)?;
    let template =
        std::fs::read_to_string(root().join(XMLSEC1_CRATE).join("xml-sec-xmlsec1.pc.in"))
            .map_err(|error| format!("read the pkg-config template: {error}"))?;
    let defines = template_defines(&template)?;
    // libxmlsec1's convention for a consumer of the static library.
    let mut static_defines = defines.clone();
    static_defines.push("-DXMLSEC_STATIC=1".to_owned());
    let baseline = std::fs::read_to_string(root().join(ABI_BASELINE))
        .map_err(|error| format!("read {ABI_BASELINE}: {error}"))?;
    let scratch = tempfile::tempdir().map_err(|error| format!("scratch directory: {error}"))?;
    let layout_source = scratch.path().join("abi_layout.c");
    std::fs::write(&layout_source, abi_layout_program(&baseline)?)
        .map_err(|error| format!("write {}: {error}", layout_source.display()))?;
    let probe_source = scratch.path().join("abi_probe.c");
    std::fs::write(&probe_source, probe_program(&exports, &exported_strings()?))
        .map_err(|error| format!("write {}: {error}", probe_source.display()))?;
    let libraries = (&shared, archive.as_path(), native.as_slice());
    let both = (defines.as_slice(), static_defines.as_slice());
    let layout = measure(
        runner,
        &layout_source,
        libraries,
        both,
        &target,
        scratch.path(),
    )?;
    let probes = measure(
        runner,
        &probe_source,
        libraries,
        both,
        &target,
        scratch.path(),
    )?;
    let generated = snapshot(&tuple, &shared.shared, &exports, &layout, &probes)?;
    let path = root().join(snapshot_path(&tuple));
    if options.generate {
        std::fs::write(&path, &generated)
            .map_err(|error| format!("write {}: {error}", path.display()))?;
        println!(
            "{}: {} written",
            Target::Xmlsec1.package(),
            snapshot_path(&tuple)
        );
        return Ok(());
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    if let Some(difference) = line_difference(("committed", &committed), ("generated", &generated))
    {
        let kept = keep(&tuple, &generated);
        return Err(format!(
            "{}: the ABI of {tuple} differs from {}: {difference}{kept}; an intended change is \
             accepted by regenerating it with `capi --abi --generate`",
            Target::Xmlsec1.package(),
            snapshot_path(&tuple)
        )
        .into());
    }
    println!(
        "{}: the ABI of {tuple} matches {} ({} exports)",
        Target::Xmlsec1.package(),
        snapshot_path(&tuple),
        exports.len()
    );
    Ok(())
}

/// The first line where `right` differs from `left`, described with the
/// names of the two sides.
pub(crate) fn line_difference(
    (left_name, left): (&str, &str),
    (right_name, right): (&str, &str),
) -> Option<String> {
    let mut left_lines = left.lines();
    let mut right_lines = right.lines();
    for number in 1.. {
        match (left_lines.next(), right_lines.next()) {
            (None, None) => return None,
            (one, other) if one == other => {}
            (one, other) => {
                return Some(format!(
                    "line {number}: {left_name} {one:?}, {right_name} {other:?}"
                ));
            }
        }
    }
    None
}

/// The strings the headers export: every variable the library exports is
/// one of `strings.h`'s `const xmlChar name[]`.
fn exported_strings() -> Result<BTreeSet<String>, String> {
    let header = root().join(XMLSEC1_CRATE).join("include/xmlsec/strings.h");
    let text = std::fs::read_to_string(&header)
        .map_err(|error| format!("read {}: {error}", header.display()))?;
    Ok(declared_variables(&text, "xmlSec"))
}

/// Keeps the generated snapshot under `target/capi-abi` for review or upload.
fn keep(tuple: &str, generated: &str) -> String {
    let directory = root().join("target/capi-abi");
    let file = directory.join(format!("xml-sec-xmlsec1-abi-{tuple}.json"));
    match std::fs::create_dir_all(&directory).and_then(|()| std::fs::write(&file, generated)) {
        Ok(()) => format!("; the generated snapshot is kept in {}", file.display()),
        Err(error) => format!("; the generated snapshot could not be kept: {error}"),
    }
}
