//! `package`: installs one C package with `cargo cinstall` and completes it:
//! the pkg-config flags and `CMake` package the CI's cargo-c release does not
//! write yet, and the license notices of the linked dependency graph.
//! `--check` builds and runs consumers against the installation;
//! `--coexist` installs `xmlsec1-rs` into a prefix that holds upstream
//! libxmlsec1 and runs a consumer of each.

mod cmake;
mod notices;
#[cfg(test)]
mod tests;

use crate::c_package;
use crate::capi::{compiler, compiler_step};
use crate::repo::{Failure, Step, command, require, root, spawn};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

const USAGE: &str = "usage: xml-sec-tools package <xmlsec1-rs|xml-sec|xml-sec-fips> --prefix <dir> \
[--destdir <dir>] [--libdir <dir>] [--profile <name>] [--check] [--coexist]";

/// The packages of [packaging](docs/packaging.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Package {
    Xmlsec1Rs,
    XmlSec,
    XmlSecFips,
}

impl Package {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "xmlsec1-rs" => Some(Self::Xmlsec1Rs),
            "xml-sec" => Some(Self::XmlSec),
            "xml-sec-fips" => Some(Self::XmlSecFips),
            _ => None,
        }
    }

    /// The library, pkg-config and `CMake` name.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Xmlsec1Rs => "xmlsec1-rs",
            Self::XmlSec => "xml-sec",
            Self::XmlSecFips => "xml-sec-fips",
        }
    }

    fn crate_name(self) -> &'static str {
        match self {
            Self::Xmlsec1Rs => "xml-sec-xmlsec1",
            Self::XmlSec => "xml-sec-capi",
            Self::XmlSecFips => "xml-sec-capi-fips",
        }
    }

    /// The crate manifest, relative to the repository root.
    pub(crate) fn manifest(self) -> &'static str {
        match self {
            Self::Xmlsec1Rs => c_package::XMLSEC1_MANIFEST,
            Self::XmlSec => "crates/xml-sec-capi/Cargo.toml",
            Self::XmlSecFips => "crates/xml-sec-capi-fips/Cargo.toml",
        }
    }

    /// The Cargo arguments selecting the crate: a workspace member by name,
    /// the FIPS crate (its own workspace) by its manifest.
    pub(crate) fn cargo_selection(self) -> Vec<String> {
        match self {
            Self::XmlSecFips => vec!["--manifest-path".into(), self.manifest().into()],
            _ => vec!["-p".into(), self.crate_name().into()],
        }
    }

    /// License files of the repository the package installs beside its
    /// generated notices.
    pub(crate) fn license_files(self) -> Vec<&'static str> {
        let mut files = vec!["LICENSE", "LICENSE-THIRD-PARTY"];
        if self == Self::Xmlsec1Rs {
            files.push("crates/xml-sec-xmlsec1/include/xmlsec/Copyright");
        }
        files
    }

    /// Definitions a consumer of the static library needs: the
    /// libxmlsec1-compatible headers (`xmlsec/exports.h`) import every
    /// symbol from a DLL on Windows unless `XMLSEC_STATIC` is defined.
    pub(crate) fn static_defines(self) -> Vec<String> {
        match self {
            Self::Xmlsec1Rs => vec!["XMLSEC_STATIC=1".into()],
            Self::XmlSec | Self::XmlSecFips => Vec::new(),
        }
    }

    /// A C consumer of the package's headers that exits 0 when the library
    /// initializes; the FIPS package must also create its FIPS provider.
    pub(crate) fn consumer(self) -> &'static str {
        match self {
            Self::Xmlsec1Rs => XMLSEC1_CONSUMER,
            Self::XmlSec => CLEAN_API_CONSUMER,
            Self::XmlSecFips => FIPS_CONSUMER,
        }
    }
}

const XMLSEC1_CONSUMER: &str = r#"#include <stdio.h>
#include <xmlsec/xmlsec.h>

int main(void) {
    if (xmlSecInit() < 0) {
        return 1;
    }
    if (xmlSecCheckVersion() != 1) {
        return 2;
    }
    xmlSecShutdown();
    puts("xmlsec initialized and its version checked");
    return 0;
}
"#;

const CLEAN_API_CONSUMER: &str = r#"#include <stdio.h>
#include <xml_sec.h>

int main(void) {
    XsProvider provider;
    if (xs_abi_version() != XS_ABI_VERSION) {
        return 1;
    }
    if (xs_provider_new_rustcrypto(&provider, NULL) != XS_OK) {
        return 2;
    }
    xs_provider_destroy(provider);
    puts("xml-sec provider created");
    return 0;
}
"#;

const FIPS_CONSUMER: &str = r#"#include <stdio.h>
#include <xml_sec.h>

int main(void) {
    XsProvider provider;
    if (xs_abi_version() != XS_ABI_VERSION) {
        return 1;
    }
    if (xs_provider_new_aws_lc_fips(&provider, NULL) != XS_OK) {
        return 2;
    }
    xs_provider_destroy(provider);
    puts("xml-sec FIPS provider created");
    return 0;
}
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) package: Package,
    pub(crate) prefix: PathBuf,
    pub(crate) destdir: Option<PathBuf>,
    pub(crate) libdir: String,
    pub(crate) profile: Option<String>,
    pub(crate) check: bool,
    pub(crate) coexist: bool,
}

/// Directories below the prefix the tool installs into, so it knows where
/// every file lands without recomputing cargo-c's defaults.
const INCLUDEDIR: &str = "include";
const DATADIR: &str = "share";
const BINDIR: &str = "bin";

pub(crate) fn parse(mut args: impl Iterator<Item = String>) -> Result<Options, String> {
    let package = args
        .next()
        .and_then(|name| Package::parse(&name))
        .ok_or(USAGE)?;
    let mut options = Options {
        package,
        prefix: PathBuf::new(),
        destdir: None,
        libdir: "lib".into(),
        profile: None,
        check: false,
        coexist: false,
    };
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--prefix" => options.prefix = PathBuf::from(value()?),
            "--destdir" => options.destdir = Some(PathBuf::from(value()?)),
            "--libdir" => options.libdir = value()?,
            "--profile" => options.profile = Some(value()?),
            "--check" => options.check = true,
            "--coexist" => options.coexist = true,
            _ => return Err(USAGE.into()),
        }
    }
    if !options.prefix.is_absolute() {
        return Err(format!("--prefix must be absolute\n{USAGE}"));
    }
    if Path::new(&options.libdir).is_absolute() {
        return Err("--libdir is relative to the prefix".into());
    }
    // The CMake package locates the prefix by the depth of libdir below it,
    // counted on the text: `Path::components` would hide an inner `.`.
    if options
        .libdir
        .split(['/', '\\'])
        .any(|part| part == "." || part == "..")
        || Path::new(&options.libdir)
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err("--libdir names directories below the prefix, without . or ..".into());
    }
    if options.coexist && options.package != Package::Xmlsec1Rs {
        return Err("--coexist installs xmlsec1-rs next to upstream libxmlsec1".into());
    }
    if options.coexist && options.destdir.is_some() {
        return Err("--coexist installs into the prefix itself, not under --destdir".into());
    }
    if options.coexist && options.check {
        return Err("--coexist runs its own consumers of both libraries; drop --check".into());
    }
    Ok(options)
}

/// `path` under `destdir`, as `make install DESTDIR=` places it.
pub(crate) fn staged(destdir: Option<&Path>, path: &Path) -> PathBuf {
    match destdir {
        None => path.to_path_buf(),
        Some(destdir) => {
            let mut joined = destdir.to_path_buf();
            for component in path.components() {
                if !matches!(component, Component::Prefix(_) | Component::RootDir) {
                    joined.push(component);
                }
            }
            joined
        }
    }
}

/// The installed `.pc` text with the configured flags on its `Cflags` line,
/// unchanged when cargo-c already wrote them.
pub(crate) fn completed_pc(pc: &str, cflags: &str) -> Result<String, String> {
    let mut found = false;
    let lines: Vec<String> = pc
        .lines()
        .map(|line| match line.strip_prefix("Cflags:") {
            Some(existing) => {
                found = true;
                if existing.contains(cflags) {
                    line.to_owned()
                } else {
                    let existing = existing.trim();
                    if existing.is_empty() {
                        format!("Cflags: {cflags}")
                    } else {
                        format!("Cflags: {existing} {cflags}")
                    }
                }
            }
            None => line.to_owned(),
        })
        .collect();
    if !found {
        return Err("the installed pkg-config file has no Cflags line".into());
    }
    Ok(lines.join("\n") + "\n")
}

/// The value of the `.pc` field `name`, e.g. `Libs.private`.
fn pc_field<'a>(pc: &'a str, name: &str) -> &'a str {
    pc.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .unwrap_or("")
        .trim()
}

/// The installed shared library of `name` in a directory listing of
/// `(file, symlink target)`: the regular file the development link
/// (`lib<name>.so`, `lib<name>.dylib`) resolves to, so files left by earlier
/// installations are not taken for it, and the versioned link resolving to
/// that file as the SONAME (the file itself when there is none).
/// `install_name_dir` is where a Mach-O library records itself; `None` for
/// ELF.
pub(crate) fn unix_shared(
    name: &str,
    files: &[(String, Option<String>)],
    install_name_dir: Option<&str>,
) -> Option<cmake::Shared> {
    let base = format!("lib{name}");
    let mach_o = install_name_dir.is_some();
    let canonical = if mach_o {
        format!("{base}.dylib")
    } else {
        format!("{base}.so")
    };
    // `lib<name>.so.<version>` or `lib<name>.<version>.dylib`, the version
    // made of digits and dots only, so another library sharing the prefix
    // (`lib<name>-extra.so.1`) is not taken for this one.
    let versioned = |file: &str| -> bool {
        let version = if mach_o {
            file.strip_prefix(base.as_str())
                .and_then(|rest| rest.strip_prefix('.'))
                .and_then(|rest| rest.strip_suffix(".dylib"))
        } else {
            file.strip_prefix(base.as_str())
                .and_then(|rest| rest.strip_prefix(".so."))
        };
        version.is_some_and(|version| {
            !version.is_empty() && version.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
    };
    let target_of = |file: &str| {
        files
            .iter()
            .find(|(listed, _)| listed == file)
            .map(|(_, target)| target)
    };
    // The regular file a link chain inside the directory ends at; a chain
    // longer than the directory is a cycle.
    let resolve = |start: &str| -> Option<String> {
        let mut current = start.to_owned();
        for _ in 0..=files.len() {
            match target_of(&current)? {
                None => return Some(current),
                Some(target) => current.clone_from(target),
            }
        }
        None
    };
    let file = if target_of(&canonical).is_some() {
        resolve(&canonical)?
    } else {
        // No development link: the one versioned regular file.
        let mut regular = files
            .iter()
            .filter(|(file, target)| target.is_none() && versioned(file));
        let (only, _) = regular.next()?;
        if regular.next().is_some() {
            return None;
        }
        only.clone()
    };
    let linked = files
        .iter()
        .filter(|(link, target)| {
            target.is_some() && versioned(link) && resolve(link).as_deref() == Some(file.as_str())
        })
        .map(|(link, _)| link)
        .min_by_key(|link| link.len())
        .map_or_else(|| file.clone(), Clone::clone);
    let soname = match install_name_dir {
        None => linked,
        Some(directory) => format!("{directory}/{linked}"),
    };
    Some(cmake::Shared::Unix { file, soname })
}

/// The entries of `directory` as `(name, symlink target name)`.
fn listing(directory: &Path) -> Vec<(String, Option<String>)> {
    std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let target = if entry.file_type().ok()?.is_symlink() {
                let link = std::fs::read_link(entry.path()).ok()?;
                Some(link.file_name()?.to_string_lossy().into_owned())
            } else {
                None
            };
            Some((entry.file_name().to_string_lossy().into_owned(), target))
        })
        .collect()
}

/// The vendored-code notices `LICENSE-THIRD-PARTY` names, as (repository
/// path, installed name): the full texts it only points to.
pub(crate) fn vendored_notices(third_party: &str) -> Vec<(String, String)> {
    let mut notices = Vec::new();
    for word in third_party.split_whitespace() {
        let path = word.trim_end_matches(['.', ',', ';', ':']);
        let Some(relative) = path.strip_prefix("src/") else {
            continue;
        };
        let is_notice = Path::new(relative)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("LICENSE"));
        let entry = (path.to_owned(), relative.replace('/', "-"));
        if is_notice && !notices.contains(&entry) {
            notices.push(entry);
        }
    }
    notices
}

fn forward(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

struct Paths {
    /// The prefix as the installed files see it.
    prefix: PathBuf,
    /// Where the files are on disk now (the prefix under the destdir).
    staged: PathBuf,
    libdir: String,
}

impl Paths {
    fn staged_libdir(&self) -> PathBuf {
        self.staged.join(&self.libdir)
    }
}

/// Runs `cargo cinstall` and completes the installation; returns its paths.
fn install(options: &Options, destdir: Option<&Path>) -> Result<Paths, Failure> {
    let package = options.package;
    let mut args: Vec<String> = vec!["cinstall".into()];
    args.extend(package.cargo_selection());
    if package == Package::XmlSecFips {
        // Its own workspace, built into the repository's target directory.
        args.extend(["--target-dir".into(), forward(&root().join("target"))]);
    }
    match &options.profile {
        Some(profile) => args.extend(["--profile".into(), profile.clone()]),
        None => args.push("--release".into()),
    }
    args.extend([
        "--prefix".into(),
        forward(&options.prefix),
        "--libdir".into(),
        options.libdir.clone(),
        "--includedir".into(),
        INCLUDEDIR.into(),
        "--datadir".into(),
        DATADIR.into(),
        "--bindir".into(),
        BINDIR.into(),
    ]);
    if let Some(destdir) = destdir {
        args.extend(["--destdir".into(), forward(destdir)]);
    }
    let paths = Paths {
        prefix: options.prefix.clone(),
        staged: staged(destdir, &options.prefix),
        libdir: options.libdir.clone(),
    };
    let cmake_before = cmake_snapshot(package, &paths);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    require(spawn(&Step::new(
        format!("install {}", package.name()),
        "cargo",
        &arg_refs,
    ))?)?;

    let manifest = std::fs::read_to_string(root().join(package.manifest()))
        .map_err(|error| format!("read {}: {error}", package.manifest()))?;
    complete(
        package,
        &paths,
        &manifest,
        &cargo_metadata(package)?,
        cmake_before,
    )?;
    Ok(paths)
}

/// The two `CMake` package files of `package` in its installation.
fn cmake_files(package: Package, paths: &Paths) -> [PathBuf; 2] {
    let directory = paths.staged_libdir().join("cmake").join(package.name());
    [
        directory.join(format!("{}-config.cmake", package.name())),
        directory.join(format!("{}-config-version.cmake", package.name())),
    ]
}

/// When the installed `CMake` configuration was last modified, taken before
/// `cargo cinstall`: a configuration modified after it was written by that
/// cargo-c run. Nothing is removed beforehand, so a failed install leaves
/// the earlier package usable.
fn cmake_snapshot(package: Package, paths: &Paths) -> Option<std::time::SystemTime> {
    let [config, _] = cmake_files(package, paths);
    std::fs::metadata(config).and_then(|m| m.modified()).ok()
}

/// The resolved dependency graph of `package`'s workspace.
fn cargo_metadata(package: Package) -> Result<Value, Failure> {
    let mut args: Vec<String> = vec!["metadata".into(), "--format-version".into(), "1".into()];
    if package == Package::XmlSecFips {
        args.extend(["--manifest-path".into(), package.manifest().into()]);
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = command(&Step::new("cargo metadata", "cargo", &arg_refs))
        .output()
        .map_err(|error| format!("cargo metadata: {error}"))?;
    require(output.status)?;
    Ok(serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("parse cargo metadata: {error}"))?)
}

/// Completes what `cargo cinstall` installed in `paths`: the configured
/// consumer flags in the pkg-config file, the `CMake` package when cargo-c
/// did not write one, and the license notices.
fn complete(
    package: Package,
    paths: &Paths,
    manifest: &str,
    metadata: &Value,
    cmake_before: Option<std::time::SystemTime>,
) -> Result<(), Failure> {
    let pc_path = paths
        .staged_libdir()
        .join("pkgconfig")
        .join(format!("{}.pc", package.name()));
    let mut pc = std::fs::read_to_string(&pc_path)
        .map_err(|error| format!("read {}: {error}", pc_path.display()))?;
    if let Some(cflags) = c_package::consumer_cflags(manifest)? {
        let completed = completed_pc(&pc, &cflags)?;
        if completed != pc {
            std::fs::write(&pc_path, &completed)
                .map_err(|error| format!("write {}: {error}", pc_path.display()))?;
            pc = completed;
        }
    }
    if cmake_snapshot(package, paths).is_none_or(|now| Some(now) == cmake_before) {
        // Absent, or not touched by this cargo-c run: an earlier
        // installation's files (ours or an older cargo-c's) are replaced.
        write_cmake(package, paths, &pc, manifest)?;
    }
    write_notices(package, paths, metadata)
}

fn write_cmake(package: Package, paths: &Paths, pc: &str, manifest: &str) -> Result<(), Failure> {
    let [config, version] = cmake_files(package, paths);
    let directory = config.parent().expect("the CMake package directory");
    let table = |key: &str| -> Result<String, String> {
        let document: toml_edit::DocumentMut = manifest
            .parse()
            .map_err(|error| format!("parse {}: {error}", package.manifest()))?;
        document["package"]["metadata"]["capi"]["cmake"][key]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("{} has no capi.cmake.{key}", package.manifest()))
    };
    let staged_libdir = paths.staged_libdir();
    let name = package.name();
    let windows = cfg!(windows);
    let files = listing(&staged_libdir);
    let shared = if windows {
        let bindir = paths.staged.join(BINDIR);
        let dll = format!("{name}.dll");
        let import_library = [format!("{name}.dll.lib"), format!("{name}.dll.a")]
            .into_iter()
            .find(|file| staged_libdir.join(file).is_file());
        match import_library {
            Some(import_library) if bindir.join(&dll).is_file() => Some(cmake::Shared::Windows {
                dll,
                import_library,
            }),
            _ => None,
        }
    } else {
        let install_name_dir =
            cfg!(target_os = "macos").then(|| forward(&paths.prefix.join(&paths.libdir)));
        unix_shared(name, &files, install_name_dir.as_deref())
    };
    let static_file = [format!("lib{name}.a"), format!("{name}.lib")]
        .into_iter()
        .find(|file| files.iter().any(|(listed, _)| listed == file));
    let cmake = cmake::Package {
        name: name.into(),
        namespace: table("namespace")?,
        target: table("target")?,
        version: pc_field(pc, "Version").to_owned(),
        libdir: paths.libdir.replace('\\', "/"),
        bindir: BINDIR.into(),
        includedir: format!("{INCLUDEDIR}/{name}"),
        // Passed whole; refused when its shell syntax is broken, as
        // pkg-config would refuse it.
        compile_flags: match c_package::consumer_cflags(manifest)? {
            Some(flags) => {
                cmake::shell_words(&flags)?;
                Some(flags)
            }
            None => None,
        },
        shared,
        static_file,
        static_defines: package.static_defines(),
        link_libraries: cmake::link_libraries(pc_field(pc, "Libs.private")),
        pointer_bytes: std::mem::size_of::<usize>(),
    };
    std::fs::create_dir_all(directory)
        .map_err(|error| format!("create {}: {error}", directory.display()))?;
    std::fs::write(&config, cmake.render_config())
        .map_err(|error| format!("write {}: {error}", config.display()))?;
    std::fs::write(&version, cmake.render_version())
        .map_err(|error| format!("write {}: {error}", version.display()))?;
    Ok(())
}

fn write_notices(package: Package, paths: &Paths, metadata: &Value) -> Result<(), Failure> {
    let directory = paths
        .staged
        .join(DATADIR)
        .join("licenses")
        .join(package.name());
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("create {}: {error}", directory.display()))?;
    let copy = |source: PathBuf, name: &str| -> Result<(), String> {
        std::fs::copy(&source, directory.join(name))
            .map(drop)
            .map_err(|error| format!("copy {}: {error}", source.display()))
    };
    for file in package.license_files() {
        let source = root().join(file);
        let name = source
            .file_name()
            .expect("a license file name")
            .to_string_lossy()
            .into_owned();
        copy(source, &name)?;
    }
    // Every package embeds the core and with it the vendored code.
    let third_party = std::fs::read_to_string(root().join("LICENSE-THIRD-PARTY"))
        .map_err(|error| format!("read LICENSE-THIRD-PARTY: {error}"))?;
    for (source, name) in vendored_notices(&third_party) {
        copy(root().join(source), &name)?;
    }
    let text = notices::render(
        metadata,
        package.crate_name(),
        |directory| {
            std::fs::read_dir(directory)
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.is_file())
                .collect()
        },
        |path| {
            std::fs::read_to_string(path)
                .map_err(|error| format!("read {}: {error}", path.display()))
        },
    )?;
    let target = directory.join("THIRD-PARTY-NOTICES");
    std::fs::write(&target, text)
        .map_err(|error| format!("write {}: {error}", target.display()))?;
    Ok(())
}

/// The environment that lets a program load a library installed in `paths`.
fn library_path(paths: &Paths) -> (&'static str, String) {
    let separator = if cfg!(windows) { ";" } else { ":" };
    let (key, directory) = if cfg!(windows) {
        ("PATH", paths.staged.join(BINDIR))
    } else if cfg!(target_os = "macos") {
        ("DYLD_LIBRARY_PATH", paths.staged_libdir())
    } else {
        ("LD_LIBRARY_PATH", paths.staged_libdir())
    };
    let inherited = std::env::var(key).unwrap_or_default();
    let value = if inherited.is_empty() {
        directory.display().to_string()
    } else {
        format!("{}{separator}{inherited}", directory.display())
    };
    (key, value)
}

fn host() -> Result<String, Failure> {
    let output = std::process::Command::new("rustc")
        .arg("-vV")
        .output()
        .map_err(|error| format!("rustc -vV: {error}"))?;
    Ok(crate::capi::host(&String::from_utf8_lossy(&output.stdout))?)
}

/// The compiler arguments building `source` into `program` with the
/// `pkg-config` output `flags`, split with its shell rules (an escaped
/// space in a path stays inside one argument).
pub(crate) fn consumer_args(
    source: &Path,
    program: &Path,
    flags: &str,
) -> Result<Vec<String>, String> {
    let mut args = vec![forward(source), "-o".into(), forward(program)];
    args.extend(cmake::shell_words(flags)?);
    Ok(args)
}

/// Builds the package's consumer with the flags `pkg-config` reports for
/// `module` and runs it with `run_env`.
fn pkg_config_consumer(
    scratch: &Path,
    source_text: &str,
    module: &str,
    pkgconfig_dirs: &str,
    define_prefix: Option<&Path>,
    run_env: (&str, String),
) -> Result<(), Failure> {
    let source = scratch.join(format!("{module}-consumer.c"));
    std::fs::write(&source, source_text).map_err(|error| format!("write consumer: {error}"))?;
    let mut query: Vec<String> = Vec::new();
    if let Some(prefix) = define_prefix {
        query.push(format!("--define-variable=prefix={}", forward(prefix)));
    }
    query.extend(["--cflags".into(), "--libs".into(), module.into()]);
    let refs: Vec<&str> = query.iter().map(String::as_str).collect();
    let output = command(
        &Step::new("pkg-config", "pkg-config", &refs).with_env("PKG_CONFIG_PATH", pkgconfig_dirs),
    )
    .output()
    .map_err(|error| format!("pkg-config: {error}"))?;
    require(output.status)?;
    let flags = String::from_utf8_lossy(&output.stdout).into_owned();
    let program = scratch.join(format!("{module}-consumer"));
    let tool = compiler(&host()?, &source)?;
    let args = consumer_args(&source, &program, &flags)?;
    require(spawn(&compiler_step(&tool, &source, args))?)?;
    let program_text = forward(&program);
    require(spawn(
        &Step::new(format!("run the {module} consumer"), &program_text, &[])
            .with_env(run_env.0, run_env.1),
    )?)?;
    println!("{module}: pkg-config consumer runs");
    Ok(())
}

/// Builds and runs the package's consumer through its `CMake` package, with
/// the shared and the static target.
fn cmake_consumers(
    package: Package,
    paths: &Paths,
    scratch: &Path,
    manifest: &str,
) -> Result<(), Failure> {
    let document: toml_edit::DocumentMut = manifest
        .parse()
        .map_err(|error| format!("parse {}: {error}", package.manifest()))?;
    let namespace = document["package"]["metadata"]["capi"]["cmake"]["namespace"]
        .as_str()
        .ok_or("no capi.cmake.namespace")?;
    let target = document["package"]["metadata"]["capi"]["cmake"]["target"]
        .as_str()
        .ok_or("no capi.cmake.target")?;
    let project = scratch.join("cmake-consumer");
    std::fs::create_dir_all(&project)
        .map_err(|error| format!("create {}: {error}", project.display()))?;
    std::fs::write(project.join("consumer.c"), package.consumer())
        .map_err(|error| format!("write consumer: {error}"))?;
    std::fs::write(
        project.join("CMakeLists.txt"),
        format!(
            "cmake_minimum_required(VERSION 3.15)\nproject(consumer C)\n\
             find_package({name} REQUIRED)\nadd_executable(consumer consumer.c)\n\
             target_link_libraries(consumer PRIVATE ${{CONSUMER_TARGET}})\n\
             enable_testing()\nadd_test(NAME consumer COMMAND consumer)\n",
            name = package.name()
        ),
    )
    .map_err(|error| format!("write CMakeLists.txt: {error}"))?;
    let run_env = library_path(paths);
    for (variant, imported) in [
        ("shared", format!("{namespace}::{target}")),
        ("static", format!("{namespace}::{target}-static")),
    ] {
        let build = scratch.join(format!("cmake-build-{variant}"));
        let configure = [
            "-S".to_owned(),
            forward(&project),
            "-B".to_owned(),
            forward(&build),
            format!("-DCMAKE_PREFIX_PATH={}", forward(&paths.staged)),
            format!("-DCONSUMER_TARGET={imported}"),
        ];
        let refs: Vec<&str> = configure.iter().map(String::as_str).collect();
        require(spawn(&Step::new("cmake configure", "cmake", &refs))?)?;
        let build_text = forward(&build);
        require(spawn(&Step::new(
            "cmake build",
            "cmake",
            &["--build", &build_text, "--config", "Release"],
        ))?)?;
        require(spawn(
            &Step::new(
                "ctest",
                "ctest",
                &[
                    "--test-dir",
                    &build_text,
                    "-C",
                    "Release",
                    "--output-on-failure",
                ],
            )
            .with_env(run_env.0, run_env.1.clone()),
        )?)?;
        println!("{}: CMake consumer runs with {imported}", package.name());
    }
    Ok(())
}

/// Relative paths of every file and symlink below `directory`.
pub(crate) fn installed_files(directory: &Path) -> BTreeSet<PathBuf> {
    fn walk(base: &Path, directory: &Path, files: &mut BTreeSet<PathBuf>) {
        for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                walk(base, &path, files);
            } else if let Ok(relative) = path.strip_prefix(base) {
                files.insert(relative.to_path_buf());
            }
        }
    }
    let mut files = BTreeSet::new();
    walk(directory, directory, &mut files);
    files
}

/// Installs `xmlsec1-rs` next to upstream libxmlsec1 in `options.prefix`:
/// no file of one replaces a file of the other, and a consumer built with
/// each one's pkg-config flags runs.
fn coexist(options: &Options) -> Result<(), Failure> {
    let upstream = installed_files(&options.prefix);
    let marker = PathBuf::from(&options.libdir).join("pkgconfig/xmlsec1.pc");
    if !upstream.contains(&marker) {
        return Err(format!(
            "{} holds no upstream libxmlsec1 ({} is missing)",
            options.prefix.display(),
            marker.display()
        )
        .into());
    }
    let scratch = tempfile::tempdir().map_err(|error| format!("scratch directory: {error}"))?;
    let stage = scratch.path().join("stage");
    let staged_paths = install(options, Some(&stage))?;
    let ours = installed_files(&staged_paths.staged);
    let shared: Vec<&PathBuf> = ours.intersection(&upstream).collect();
    if !shared.is_empty() {
        return Err(format!("xmlsec1-rs would replace upstream files: {shared:?}").into());
    }
    let paths = install(options, None)?;
    let pkgconfig = forward(&paths.staged_libdir().join("pkgconfig"));
    let inherited = std::env::var("PKG_CONFIG_PATH").unwrap_or_default();
    let search = if inherited.is_empty() {
        pkgconfig
    } else {
        format!("{pkgconfig}:{inherited}")
    };
    for module in ["xmlsec1", "xmlsec1-rs"] {
        pkg_config_consumer(
            scratch.path(),
            XMLSEC1_CONSUMER,
            module,
            &search,
            None,
            library_path(&paths),
        )?;
    }
    println!(
        "xmlsec1-rs and libxmlsec1 coexist in {}: {} files of ours, none replacing one of {}",
        options.prefix.display(),
        ours.len(),
        upstream.len()
    );
    Ok(())
}

pub(crate) fn run(args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let options = parse(args)?;
    if options.coexist {
        return coexist(&options);
    }
    let paths = install(&options, options.destdir.as_deref())?;
    if options.check {
        let manifest = std::fs::read_to_string(root().join(options.package.manifest()))
            .map_err(|error| format!("read {}: {error}", options.package.manifest()))?;
        let scratch = tempfile::tempdir().map_err(|error| format!("scratch directory: {error}"))?;
        if !cfg!(windows) {
            pkg_config_consumer(
                scratch.path(),
                options.package.consumer(),
                options.package.name(),
                &forward(&paths.staged_libdir().join("pkgconfig")),
                options.destdir.is_some().then_some(paths.staged.as_path()),
                library_path(&paths),
            )?;
        }
        cmake_consumers(options.package, &paths, scratch.path(), &manifest)?;
    }
    Ok(())
}
