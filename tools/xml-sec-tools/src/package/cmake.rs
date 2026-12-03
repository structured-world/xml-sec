//! The `CMake` package (`<name>-config.cmake`, `<name>-config-version.cmake`)
//! the cargo-c release in CI does not generate yet, written from the files
//! `cargo cinstall` installed, in the form cargo-c's generator writes.

use std::fmt::Write as _;

/// The installed shared library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Shared {
    /// ELF or Mach-O: the file in libdir and the name the linker records.
    Unix { file: String, soname: String },
    /// A DLL in bindir and its import library in libdir.
    Windows { dll: String, import_library: String },
}

/// What one installed package offers a `CMake` consumer. Directories are
/// relative to the prefix, with `/` separators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Package {
    pub(crate) name: String,
    pub(crate) namespace: String,
    pub(crate) target: String,
    pub(crate) version: String,
    pub(crate) libdir: String,
    pub(crate) bindir: String,
    pub(crate) includedir: String,
    /// The configured consumer flags, in pkg-config's shell syntax.
    pub(crate) compile_flags: Option<String>,
    pub(crate) shared: Option<Shared>,
    pub(crate) static_file: Option<String>,
    /// Definitions a consumer of the static library compiles with.
    pub(crate) static_defines: Vec<String>,
    pub(crate) link_libraries: Vec<String>,
    pub(crate) pointer_bytes: usize,
}

const PREFIX: &str = "${_cargo_c_import_prefix}";

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        // A literal `;` would split the value into list items.
        .replace(';', "\\;")
}

/// Splits pkg-config flags with the shell rules pkg-config applies to
/// `Cflags`: whitespace separates, single quotes are literal, double quotes
/// keep whitespace and honour `\` before `\`, `"`, `$` and a backquote, and
/// a `\` outside quotes escapes the next character.
pub(crate) fn shell_words(flags: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = flags.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => word.push(c),
                        None => return Err(format!("unterminated ' in {flags:?}")),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(c @ ('\\' | '"' | '$' | '`')) => word.push(c),
                            Some(c) => {
                                word.push('\\');
                                word.push(c);
                            }
                            None => return Err(format!("unterminated \" in {flags:?}")),
                        },
                        Some(c) => word.push(c),
                        None => return Err(format!("unterminated \" in {flags:?}")),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if let Some(c) = chars.next() {
                    word.push(c);
                }
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    if in_word {
        words.push(word);
    }
    Ok(words)
}

/// The native libraries of a pkg-config `Libs.private` value as `CMake` link
/// items: `-lfoo` becomes `foo`, `-framework Foo` stays one item.
pub(crate) fn link_libraries(libs: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut tokens = libs.split_whitespace();
    while let Some(token) = tokens.next() {
        if token == "-framework" {
            if let Some(framework) = tokens.next() {
                items.push(format!("-framework {framework}"));
            }
        } else if let Some(name) = token
            .strip_prefix("-l")
            .filter(|name| !name.starts_with(':'))
        {
            items.push(name.to_owned());
        } else {
            items.push(token.to_owned());
        }
    }
    items
}

impl Package {
    fn interface(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "    INTERFACE_INCLUDE_DIRECTORIES \"{PREFIX}/{}\"",
            escape(&self.includedir)
        );
        // One `SHELL:` group: CMake splits it with shell rules, as pkg-config
        // splits Cflags, and never de-duplicates inside it.
        if let Some(flags) = self
            .compile_flags
            .as_deref()
            .filter(|f| !f.trim().is_empty())
        {
            let _ = writeln!(
                out,
                "    INTERFACE_COMPILE_OPTIONS \"SHELL:{}\"",
                escape(flags.trim())
            );
        }
    }

    fn shared_target(&self, out: &mut String, target: &str, shared: &Shared) {
        let _ = writeln!(out, "if(NOT TARGET {target})");
        let _ = writeln!(out, "  add_library({target} SHARED IMPORTED)");
        let _ = writeln!(out, "  set_target_properties({target} PROPERTIES");
        self.interface(out);
        match shared {
            Shared::Unix { file, soname } => {
                let _ = writeln!(
                    out,
                    "    IMPORTED_LOCATION \"{PREFIX}/{}/{}\"",
                    escape(&self.libdir),
                    escape(file)
                );
                let _ = writeln!(out, "    IMPORTED_SONAME \"{}\"", escape(soname));
            }
            Shared::Windows {
                dll,
                import_library,
            } => {
                let _ = writeln!(
                    out,
                    "    IMPORTED_LOCATION \"{PREFIX}/{}/{}\"",
                    escape(&self.bindir),
                    escape(dll)
                );
                let _ = writeln!(
                    out,
                    "    IMPORTED_IMPLIB \"{PREFIX}/{}/{}\"",
                    escape(&self.libdir),
                    escape(import_library)
                );
            }
        }
        let _ = writeln!(out, "  )\nendif()");
    }

    fn static_target(&self, out: &mut String, target: &str, file: &str) {
        let _ = writeln!(out, "if(NOT TARGET {target})");
        let _ = writeln!(out, "  add_library({target} STATIC IMPORTED)");
        let _ = writeln!(out, "  set_target_properties({target} PROPERTIES");
        self.interface(out);
        if !self.static_defines.is_empty() {
            let defines: Vec<String> = self.static_defines.iter().map(|d| escape(d)).collect();
            let _ = writeln!(
                out,
                "    INTERFACE_COMPILE_DEFINITIONS \"{}\"",
                defines.join(";")
            );
        }
        let _ = writeln!(
            out,
            "    IMPORTED_LOCATION \"{PREFIX}/{}/{}\"",
            escape(&self.libdir),
            escape(file)
        );
        let _ = writeln!(out, "    IMPORTED_LINK_INTERFACE_LANGUAGES \"C\"");
        if !self.link_libraries.is_empty() {
            let libraries: Vec<String> = self.link_libraries.iter().map(|l| escape(l)).collect();
            let _ = writeln!(
                out,
                "    INTERFACE_LINK_LIBRARIES \"{}\"",
                libraries.join(";")
            );
        }
        let _ = writeln!(out, "  )\nendif()");
    }

    /// `<namespace>::<target>` is the shared library when one is installed,
    /// the static one otherwise; with both, `<namespace>::<target>-static`
    /// is the static one.
    pub(crate) fn render_config(&self) -> String {
        let depth = self
            .libdir
            .split('/')
            .filter(|part| !part.is_empty())
            .count()
            + 2;
        let up = vec![".."; depth].join("/");
        let mut out = format!(
            "# CMake package configuration of {} {}.\n\n\
             get_filename_component(_cargo_c_import_prefix \"${{CMAKE_CURRENT_LIST_DIR}}/{up}\" ABSOLUTE)\n\n",
            self.name, self.version
        );
        let target = format!("{}::{}", self.namespace, self.target);
        match (&self.shared, &self.static_file) {
            (Some(shared), Some(file)) => {
                self.shared_target(&mut out, &target, shared);
                out.push('\n');
                self.static_target(&mut out, &format!("{target}-static"), file);
            }
            (Some(shared), None) => self.shared_target(&mut out, &target, shared),
            (None, Some(file)) => self.static_target(&mut out, &target, file),
            (None, None) => {}
        }
        out.push_str("\nunset(_cargo_c_import_prefix)\n");
        out
    }

    /// Compatible with a request that is not newer and has the same major
    /// version (the same minor below 1.0); unsuitable for another pointer
    /// width. Dereferences are quoted, so an undefined variable is empty.
    pub(crate) fn render_version(&self) -> String {
        let mut parts = self.version.split('.');
        let major = parts.next().unwrap_or("0");
        let minor = parts.next().unwrap_or("0");
        let same_line = if major == "0" {
            format!(
                "\"${{PACKAGE_FIND_VERSION_MAJOR}}\" STREQUAL \"0\" AND \"${{PACKAGE_FIND_VERSION_MINOR}}\" STREQUAL \"{minor}\""
            )
        } else {
            format!("\"${{PACKAGE_FIND_VERSION_MAJOR}}\" STREQUAL \"{major}\"")
        };
        let bytes = self.pointer_bytes;
        let bits = bytes * 8;
        format!(
            "# CMake package version of {name}.\n\n\
             set(PACKAGE_VERSION \"{version}\")\n\n\
             if(\"${{PACKAGE_FIND_VERSION}}\" STREQUAL \"\")\n\
             \x20 set(PACKAGE_VERSION_COMPATIBLE TRUE)\n\
             elseif(PACKAGE_FIND_VERSION VERSION_GREATER PACKAGE_VERSION)\n\
             \x20 set(PACKAGE_VERSION_COMPATIBLE FALSE)\n\
             elseif({same_line})\n\
             \x20 set(PACKAGE_VERSION_COMPATIBLE TRUE)\n\
             \x20 if(PACKAGE_FIND_VERSION VERSION_EQUAL PACKAGE_VERSION)\n\
             \x20   set(PACKAGE_VERSION_EXACT TRUE)\n\
             \x20 endif()\n\
             else()\n\
             \x20 set(PACKAGE_VERSION_COMPATIBLE FALSE)\n\
             endif()\n\n\
             if(NOT \"${{CMAKE_SIZEOF_VOID_P}}\" STREQUAL \"\" AND NOT \"${{CMAKE_SIZEOF_VOID_P}}\" STREQUAL \"{bytes}\")\n\
             \x20 set(PACKAGE_VERSION \"${{PACKAGE_VERSION}} ({bits}bit)\")\n\
             \x20 set(PACKAGE_VERSION_UNSUITABLE TRUE)\n\
             endif()\n",
            name = self.name,
            version = escape(&self.version),
        )
    }
}
