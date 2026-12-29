//! `xmlsec1-headers [--check]`: the generic `xmlsec/*.h` headers of
//! `xml-sec-xmlsec1` are the oracle libxmlsec1's installed headers with a few
//! edits, so C sources see the declarations, layouts and macros they were
//! written against: libxml2's headers are replaced by the library's own tree
//! header (`xs_tree.h`), libxslt's by its security preferences header
//! (`xs_xslt.h`), the functions that read a file or an external
//! entity themselves or take a libxml2 parser context ([`NOT_OFFERED`]) are
//! left out, documentation that does not state what the library does is
//! restated ([`DOC_EDITS`]) or added ([`CALLER_NOTES`]), and the Windows
//! `TSTR` helpers declare the UTF-16 strings the library takes
//! ([`ABI_EDITS`]). The string
//! constants those headers declare (`strings.h`) carry the bytes the oracle
//! library exports under the same names, read from its shared library.
//! Without arguments the command writes the headers and generates the string
//! table from the oracle installed under `XMLSEC1_PREFIX`; `--check` fails on
//! any difference. Backend headers (`xmlsec/openssl/...`) are not part of the
//! generic tier.
//!
//! The oracle is the newest libxmlsec1 release: its headers declare the
//! structures with their fields and the string variables. What libxmlsec1
//! master declares beside them, and master's version, come from the ledger
//! ([`complete`]), which is itself checked against master; that version
//! becomes the crate's version module and the `Version:` line of its
//! pkg-config template.

use crate::repo::{Failure, root};
use object::{NameOrOrdinal, Object as _, ObjectSection as _};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// The headers of one build, by file name.
pub(crate) type Headers = BTreeMap<String, String>;

/// Every generic header libxmlsec1 installs.
pub(crate) const HEADERS: [&str; 27] = [
    "app.h",
    "base64.h",
    "bn.h",
    "buffer.h",
    "crypto.h",
    "dl.h",
    "errors.h",
    "exports.h",
    "io.h",
    "keyinfo.h",
    "keys.h",
    "keysdata.h",
    "keysmngr.h",
    "list.h",
    "membuf.h",
    "nodeset.h",
    "parser.h",
    "private.h",
    "strings.h",
    "templates.h",
    "transforms.h",
    "version.h",
    "x509.h",
    "xmldsig.h",
    "xmlenc.h",
    "xmlsec.h",
    "xmltree.h",
];

/// libxmlsec1 functions the library does not offer, with why: they read a
/// file or an external entity themselves, where the caller reads and passes
/// bytes, or take a libxml2 parser context, which the library has none of.
pub(crate) const NOT_OFFERED: [(&str, &str); 8] = [
    (
        "xmlSecBufferReadFile",
        "the library reads no file; the caller passes the bytes",
    ),
    (
        "xmlSecKeyReadBinaryFile",
        "the library reads no file; the caller passes the bytes to xmlSecKeyReadMemory",
    ),
    (
        "xmlSecParseFile",
        "the library reads no file; the caller passes the bytes",
    ),
    (
        "xmlSecSimpleKeysStoreLoad",
        "the library reads no file; the caller reads its keys and adopts them",
    ),
    (
        "xmlSecSimpleKeysStoreLoad_ex",
        "the library reads no file; the caller reads its keys and adopts them",
    ),
    (
        "xmlSecSimpleKeysStoreSave",
        "the library writes no file; the caller writes its keys",
    ),
    (
        "xmlSecParsePrepareCtxt",
        "the library parses with its own parser, not a libxml2 context",
    ),
    (
        "xmlSecSetExternalEntityLoader",
        "the library loads no external entity",
    ),
];

/// The header libxmlsec1 master renamed `exports.h` to. The library keeps the
/// release's header, which this one includes, so that a source written for
/// either finds the macros under its name; what master declares there and the
/// release nowhere is added to it from the ledger ([`complete`]).
pub(crate) const PLATFORMS_HEADER: (&str, &str) = (
    "platforms.h",
    "/* The platform macros under the name libxmlsec1 1.4 gives their header, and
 * the ones it added. */
#ifndef XMLSEC_PLATFORMS_H
#define XMLSEC_PLATFORMS_H

#include <xmlsec/exports.h>

#ifdef __cplusplus
extern \"C\" {
#endif /* __cplusplus */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PLATFORMS_H */
",
);

/// The include of the release's `exports.h`, and the one `xmlsec.h` takes in
/// its place, as master's does.
const PLATFORMS_INCLUDE: (&str, &str) = (
    "#include <xmlsec/exports.h>\n",
    "#include <xmlsec/platforms.h>\n",
);

/// The include that replaces libxml2's headers.
const TREE_INCLUDE: &str = "#include <xs_tree.h>";
/// The include that replaces libxslt's headers: the security preferences
/// shaped like libxslt's that the XSLT transform's interface takes.
const XSLT_INCLUDE: &str = "#include <xs_xslt.h>";

/// Lines of libxmlsec1's headers that read a field of a tree type, which
/// `xs_tree.h` declares incomplete, with the line that reads it through the
/// tree's accessor instead.
pub(crate) const FIELD_READS: [(&str, &str); 1] = [(
    "    (((node)) ? ((const char*)((node)->name)) : NULL)",
    "    (((node)) ? ((const char*)xsNodeName(node)) : NULL)",
)];

/// Documentation lines of libxmlsec1's headers that do not state what the
/// library does, with the line that does: it is built once, not by its
/// consumer, so a define changes no default of it; a certificate
/// verification without a time of its own uses the library policy's
/// verification time before the system clock; the version check compares
/// version numbers, the reported one libxmlsec1 master's and the struct
/// layouts the release's, so it promises no binary compatibility; a signature context keeps state of its
/// own in its write `KeyInfo` context, which the caller must not initialize
/// or finalize; and a context's limit narrows the library policy's, so zero
/// lifts the context's limit and leaves the policy's in force.
pub(crate) const DOC_EDITS: [(&str, &str); 32] = [
    (
        " * Note: 0 disables the limit.",
        " * Note: 0 disables only this limit. The library policy has its own, which a context can narrow but not widen.",
    ),
    (
        " * Note: 0 means unlimited.",
        " * Note: 0 sets no limit here. The library policy has its own, which a context can narrow but not widen.",
    ),
    (
        "    xmlSecSize                          maxKeyInfoChildren;  /**< the max number of child elements of the <dsig:KeyInfo /> element processed when reading; the remaining child elements are ignored and the #XMLSEC_ERRORS_R_MAX_KEYINFO_CHILDREN error is reported when the limit is reached; the default value is 10; 0 disables the limit. */",
        "    xmlSecSize                          maxKeyInfoChildren;  /**< the max number of child elements of the <dsig:KeyInfo /> element processed when reading; processing is aborted and the #XMLSEC_ERRORS_R_MAX_KEYINFO_CHILDREN error is reported when the limit is reached; the default value is 10; 0 leaves only the library policy's limit, which this one can narrow but not widen. */",
    ),
    (
        "    xmlSecSize                          maxX509DataChildren;  /**< the max number of child elements of the <dsig:X509Data /> element processed when reading; processing is aborted and the #XMLSEC_ERRORS_R_MAX_X509DATA_CHILDREN error is reported when the limit is reached; the default value is 10; 0 disables the limit. */",
        "    xmlSecSize                          maxX509DataChildren;  /**< the max number of child elements of the <dsig:X509Data /> element processed when reading; processing is aborted and the #XMLSEC_ERRORS_R_MAX_X509DATA_CHILDREN error is reported when the limit is reached; the default value is 10; 0 leaves only the library policy's limit, which this one can narrow but not widen. */",
    ),
    (
        "    unsigned int                                maxDepth;  /**< the maximum depth for transforms (eg Relationship Transform) execution (if 0 then depth check is disabled). */",
        "    unsigned int                                maxDepth;  /**< the maximum depth for transforms (eg Relationship Transform) execution (0 leaves only the library policy's limit, which this one can narrow but not widen). */",
    ),
    (
        "    xmlSecSize                                  uriReadBytesLimit;  /**< the limit on the total number of bytes read from a data source uri (if 0 then the limit is disabled). */",
        "    xmlSecSize                                  uriReadBytesLimit;  /**< the limit on the total number of bytes read from a data source uri (0 leaves only the library policy's limit, which this one can narrow but not widen). */",
    ),
    (
        "    xmlSecSize                                  xpathOpsLimit;  /**< the limit on the number of XPath operations per XPath expression performed by XPath, XPath2 and XPointer transforms; also bounds the size of the node set materialized by the XPath2 union clip (if 0 then the limits are disabled). */",
        "    xmlSecSize                                  xpathOpsLimit;  /**< the limit on the number of XPath operations per XPath expression performed by XPath, XPath2 and XPointer transforms; also bounds the size of the node set materialized by the XPath2 union clip (0 leaves only the library policy's limits, which this one can narrow but not widen). */",
    ),
    (
        "    xmlSecSize                                  maxTransforms;  /**< the limit on the number of <dsig:Transforms /> child elements (ie <dsig:Transform /> elements) processed when reading (if 0 then the limit check is disabled). */",
        "    xmlSecSize                                  maxTransforms;  /**< the limit on the number of <dsig:Transforms /> child elements (ie <dsig:Transform /> elements) processed when reading (0 leaves only the library policy's limit, which this one can narrow but not widen). */",
    ),
    (
        "    xmlSecSize                  maxReferences;  /**< the max total number of &lt;dsig:Reference/&gt; elements processed for this signature (both the &lt;dsig:SignedInfo/&gt; and the &lt;dsig:Manifest/&gt; references); the processing is aborted and the #XMLSEC_ERRORS_R_MAX_REFERENCES error is reported when the limit is reached; the default value is 10; 0 disables the limit. */",
        "    xmlSecSize                  maxReferences;  /**< the max total number of &lt;dsig:Reference/&gt; elements processed for this signature (both the &lt;dsig:SignedInfo/&gt; and the &lt;dsig:Manifest/&gt; references); the processing is aborted and the #XMLSEC_ERRORS_R_MAX_REFERENCES error is reported when the limit is reached; the default value is 10; 0 leaves only the library policy's limit, which this one can narrow but not widen. */",
    ),
    (
        "    xmlSecKeyInfoCtx            keyInfoWriteCtx;  /**< the writing key context (not used for signature verification). */",
        "    xmlSecKeyInfoCtx            keyInfoWriteCtx;  /**< the writing key context (not used for signature verification). Reset it or copy preferences into it, but never initialize or finalize it separately: it holds state this context owns. */",
    ),
    (
        " * @brief Checks if the loaded library version is ABI compatible.",
        " * @brief Checks if the loaded library has the caller's minor version, at the same or a later subminor.",
    ),
    (
        " * @details Macro. Returns 1 if the loaded xmlsec library version is ABI compatible with",
        " * @details Macro. Compares version numbers only, not struct layouts: rebuild the caller with the library it runs against. Returns 1 if the loaded xmlsec library has the major and minor version, and at least the subminor version, of",
    ),
    (
        "    xmlSecCheckVersionABICompatible  /**< the version should be ABI compatible. */",
        "    xmlSecCheckVersionABICompatible  /**< the major and minor versions should match exactly and the library subminor version should be greater than or equal to the required one; struct layouts are not compared. */",
    ),
    (
        " * changed at compile time or at runtime by setting the flags field of the",
        " * changed at runtime by setting the flags field of the",
    ),
    (
        " * are defined with reasonable default values but can be overridden at compile",
        " * have the values the library was built with: defining one of them while",
    ),
    (
        " * time using -D&lt;CONSTANT_NAME&gt;=&lt;value&gt; CFLAGS or similar mechanisms.",
        " * building an application changes no default or limit of the library.",
    ),
    (
        " * elements processed when reading is 10 but it can be changed at compile time or",
        " * elements processed when reading is 10 but it can be changed",
    ),
    (
        " * is 1 but it can be changed at compile time or at runtime by",
        " * is 1 but it can be changed at runtime by",
    ),
    (
        " * is 1 but it can be changed at compile or at runtime by  setting the maxRetrievalMethodLevel",
        " * is 1 but it can be changed at runtime by setting the maxRetrievalMethodLevel",
    ),
    (
        " * changed at compile or at runtime by setting the maxEncryptedKeyLevel field of",
        " * changed at runtime by setting the maxEncryptedKeyLevel field of",
    ),
    (
        " * @details The default max certificate chain length is 9 but it can be changed at compile",
        " * @details The default max certificate chain length is 9 but it can be changed",
    ),
    (
        " * or at runtime by setting the certsVerificationDepth field of the xmlSecKeyInfoCtx struct.",
        " * at runtime by setting the certsVerificationDepth field of the xmlSecKeyInfoCtx struct.",
    ),
    (
        " * per signature is 10 but it can be changed at compile time or at runtime by setting",
        " * per signature is 10 but it can be changed at runtime by setting",
    ),
    (
        " * @details The default binary chunk size is 64 KB but it can be changed at compile",
        " * @details The default binary chunk size is 64 KB but it can be changed",
    ),
    (
        " * time or at runtime using the #xmlSecTransformCtxSetDefaultBinaryChunkSize function.",
        " * at runtime using the #xmlSecTransformCtxSetDefaultBinaryChunkSize function.",
    ),
    (
        " * @details The default max depth is 16 levels but it can be changed at compile",
        " * @details The default max depth is 16 levels but it can be changed",
    ),
    (
        " * time or at runtime using the #xmlSecTransformCtxSetDefaultMaxDepth function.",
        " * at runtime using the #xmlSecTransformCtxSetDefaultMaxDepth function.",
    ),
    (
        " * from a uri. It can be changed at compile time or at runtime using the",
        " * from a uri. It can be changed at runtime using the",
    ),
    (
        " * @details The default XPath operations limit is 1000000 but it can be changed at compile",
        " * @details The default XPath operations limit is 1000000 but it can be changed",
    ),
    (
        " * time or at runtime using the #xmlSecTransformCtxSetDefaultXpathOpsLimit function.",
        " * at runtime using the #xmlSecTransformCtxSetDefaultXpathOpsLimit function.",
    ),
    (
        " * is 10 but it can be changed at compile time or at runtime using the",
        " * is 10 but it can be changed at runtime using the",
    ),
    (
        "    time_t                              certsVerificationTime;  /**< the time to use for X509 certificates verification (\"not valid before\" and \"not valid after\" checks); if not positive (0 by default) then we verify certificates against the system's clock \"now\". */",
        "    time_t                              certsVerificationTime;  /**< the time to use for X509 certificates verification (\"not valid before\" and \"not valid after\" checks); if not positive (0 by default) then we verify certificates at the verification time the library policy sets, or, when it sets none, against the system's clock \"now\". */",
    ),
];

/// Functions whose headers leave out a condition the caller must meet, with
/// the comment that states it, put before the declaration.
pub(crate) const CALLER_NOTES: [(&str, &str); 1] = [(
    "xmlSecEncCtxEncryptedKeyXmlRead",
    "/**
 * @brief Decrypts an &lt;enc:EncryptedKey/&gt; element and reads the key it carries.
 * @details The operation comes from @p keyInfoCtx, not from @p encCtx: set
 * keyInfoCtx->operation to the operation the key serves before the call, which
 * fails while it is #xmlSecTransformOperationNone. Call #xmlSecEncCtxReset
 * before reading another key with the same @p encCtx.
 */",
)];

/// Declarations of libxmlsec1's headers whose types follow the consumer's
/// `UNICODE` define, with the declaration of the type the library implements.
/// libxmlsec1 fixes the width of its `TSTR` when it is built, by default with
/// `UNICODE` on Windows; this library is always that build, so its headers
/// declare UTF-16 strings and a consumer without `UNICODE` cannot pass narrow
/// ones unnoticed.
pub(crate) const ABI_EDITS: [(&str, &str); 2] = [
    (
        "XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertTstrToUtf8     (LPCTSTR str);",
        "XMLSEC_EXPORT xmlChar*           xmlSecWin32ConvertTstrToUtf8     (LPCWSTR str);",
    ),
    (
        "XMLSEC_EXPORT LPTSTR             xmlSecWin32ConvertUtf8ToTstr     (const xmlChar*  str);",
        "XMLSEC_EXPORT LPWSTR             xmlSecWin32ConvertUtf8ToTstr     (const xmlChar*  str);",
    ),
];

/// The last enumerator of the release's allocation modes, with the modes
/// libxmlsec1 master adds. Master gives the release's modes other numbers;
/// here they keep the release's, and the new ones take numbers it does not
/// use.
pub(crate) const ENUM_ADDITIONS: [(&str, &str); 1] = [(
    "    xmlSecAllocModeDouble       /**< the memory allocation mode that tries to minimize the number of malloc calls. */",
    "    xmlSecAllocModeDouble,      /**< the memory allocation mode that tries to minimize the number of malloc calls. */
    xmlSecAllocModeOneAndHalf,  /**< the memory allocation mode that grows by half of the current size. */
    xmlSecAllocModeInvalid = -1 /**< no allocation mode. */",
)];

/// `header` with libxml2's includes replaced by one include of the tree
/// header, every declaration of a [`NOT_OFFERED`] function replaced by a
/// comment saying so, every [`FIELD_READS`] line read through the accessor,
/// every [`DOC_EDITS`] line restated, every [`CALLER_NOTES`] comment put
/// before its declaration, every [`ABI_EDITS`] declaration given the
/// library's types and every [`ENUM_ADDITIONS`] enumeration completed.
pub(crate) fn adapted(text: &str) -> String {
    let mut lines = Vec::new();
    let mut included = false;
    let mut xslt_included = false;
    let mut skipping = false;
    for line in text.split_inclusive('\n') {
        if skipping {
            skipping = !line.contains(';');
            continue;
        }
        if line.trim_start().starts_with("#include <libxml/") {
            if !included {
                lines.push(format!("{TREE_INCLUDE}\n"));
                included = true;
            }
            continue;
        }
        if line.trim_start().starts_with("#include <libxslt/") {
            if !xslt_included {
                lines.push(format!("{XSLT_INCLUDE}\n"));
                xslt_included = true;
            }
            continue;
        }
        let declares = |name: &str| {
            line.starts_with("XMLSEC_EXPORT")
                && line
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .any(|word| word == name)
        };
        if let Some((_, note)) = CALLER_NOTES.iter().find(|(name, _)| declares(name)) {
            lines.push(format!("{note}\n"));
        }
        if let Some((name, reason)) = NOT_OFFERED.iter().find(|(name, _)| declares(name)) {
            lines.push(format!("/* {name} is not offered: {reason}. */\n"));
            skipping = !line.contains(';');
            continue;
        }
        let body = line.trim_end_matches(['\r', '\n']);
        if let Some((_, replacement)) = FIELD_READS
            .iter()
            .chain(&DOC_EDITS)
            .chain(&ABI_EDITS)
            .chain(&ENUM_ADDITIONS)
            .find(|(original, _)| *original == body)
        {
            lines.push(format!("{replacement}{}", &line[body.len()..]));
            continue;
        }
        lines.push(line.to_owned());
    }
    lines.concat()
}

/// Where the crate keeps its copy.
pub(crate) const TARGET: &str = "crates/xml-sec-xmlsec1/include/xmlsec";
/// The generated string table of the crate.
pub(crate) const STRINGS: &str = "crates/xml-sec-xmlsec1/src/ffi/strings.rs";
/// The ledger listing every exported string constant.
pub(crate) const LEDGER: &str = "compatibility/libxmlsec1.json";

/// The string constants the `ledger` records as exported variables of the
/// release.
pub(crate) fn declared_strings(ledger: &Value) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = ledger["items"]
        .as_array()
        .ok_or("the ledger has no items")?
        .iter()
        .filter(|item| item["kind"] == "export-variable" && item["only_in"] != "master")
        .filter_map(|item| item["name"].as_str().map(str::to_owned))
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

/// The commit the oracle installed under `prefix` was built from, as its
/// installer recorded it.
pub(crate) fn installed_commit(prefix: &Path) -> Result<String, String> {
    let marker = prefix.join(crate::install_xmlsec1::MARKER);
    let text = std::fs::read_to_string(&marker)
        .map_err(|error| format!("read {}: {error}", marker.display()))?;
    text.lines()
        .next()
        .filter(|commit| !commit.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("{} names no commit", marker.display()))
}

/// The build of the oracle installed under `prefix`, as its installer
/// recorded it: `release` or `master`.
pub(crate) fn installed_build(prefix: &Path) -> Result<String, String> {
    let marker = prefix.join(crate::install_xmlsec1::MARKER);
    let text = std::fs::read_to_string(&marker)
        .map_err(|error| format!("read {}: {error}", marker.display()))?;
    match text.lines().nth(3) {
        Some(build @ ("release" | "master")) => Ok(build.to_owned()),
        other => Err(format!(
            "{} is not a release or master build ({other:?}); install it with XMLSEC1_REVISION=release or master",
            prefix.display()
        )),
    }
}

/// The oracle's shared library under `prefix`.
pub(crate) fn library(prefix: &Path) -> PathBuf {
    prefix.join("lib").join(format!(
        "{}xmlsec1{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    ))
}

/// The bytes, through the terminating NUL, of each of `names` the shared
/// library `library` exports as data. Names it does not export are left
/// out: their declarations are conditional on a feature the oracle omits.
pub(crate) fn exported_strings(
    library: &[u8],
    names: &[String],
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let file =
        object::File::parse(library).map_err(|error| format!("parse the library: {error}"))?;
    let mut addresses = std::collections::BTreeMap::new();
    for export in file
        .exports()
        .map_err(|error| format!("library exports: {error}"))?
    {
        let export = export.map_err(|error| format!("library export: {error}"))?;
        // Only data in the image has bytes to read.
        let object::ExportTarget::Address { address } = export.target() else {
            continue;
        };
        let NameOrOrdinal::Name(name) = export.into_name() else {
            continue;
        };
        let name = String::from_utf8_lossy(&name).into_owned();
        // Mach-O prefixes C symbols with an underscore.
        let name = match file.format() {
            object::BinaryFormat::MachO => name
                .strip_prefix('_')
                .map_or_else(|| name.clone(), str::to_owned),
            _ => name,
        };
        addresses.insert(name, address);
    }
    let mut strings = Vec::new();
    for name in names {
        let Some(&address) = addresses.get(name) else {
            continue;
        };
        let section = file
            .sections()
            .find(|section| {
                section.address() <= address && address < section.address() + section.size()
            })
            .ok_or_else(|| format!("{name} lies in no section"))?;
        let data = section
            .data()
            .map_err(|error| format!("section of {name}: {error}"))?;
        let start = usize::try_from(address - section.address())
            .map_err(|_| format!("{name} lies beyond the address space"))?;
        // A section without file contents (`.bss`) has fewer bytes than its
        // address range.
        let rest = data
            .get(start..)
            .ok_or_else(|| format!("{name} lies beyond the bytes of its section"))?;
        let end = rest
            .iter()
            .position(|&byte| byte == 0)
            .ok_or_else(|| format!("{name} is not NUL-terminated"))?;
        strings.push((name.clone(), rest[..=end].to_vec()));
    }
    Ok(strings)
}

/// The Rust source exporting `strings` under their C names.
pub(crate) fn render(strings: &[(String, Vec<u8>)]) -> String {
    let mut lines = vec![
        "//! `xmlsec/strings.h`: the string constants libxmlsec1 exports, with the".to_owned(),
        "//! bytes the oracle library exports under the same names. Generated by".to_owned(),
        "//! `xml-sec-tools xmlsec1-headers`; edits are overwritten.".to_owned(),
    ];
    for (name, bytes) in strings {
        lines.push(String::new());
        lines.push("#[unsafe(no_mangle)]".to_owned());
        lines.push(render_entry(name, bytes));
    }
    lines.push(String::new());
    lines.join("\n")
}

/// The Rust declaration exporting one string under its C name.
fn render_entry(name: &str, bytes: &[u8]) -> String {
    let text: String = bytes
        .iter()
        .map(|&byte| match byte {
            b'"' => "\\\"".to_owned(),
            b'\\' => "\\\\".to_owned(),
            0 => "\\0".to_owned(),
            0x20..=0x7e => char::from(byte).to_string(),
            _ => format!("\\x{byte:02x}"),
        })
        .collect();
    let declaration = format!("pub(crate) static {name}: [u8; {}] =", bytes.len());
    let value = format!("*b\"{text}\";");
    // rustfmt's layout: one line within 100 columns, else the value on its
    // own indented line.
    if declaration.len() + 1 + value.len() <= 100 {
        format!("{declaration} {value}")
    } else {
        format!("{declaration}\n    {value}")
    }
}

/// The Rust version module of the crate.
pub(crate) const VERSION_MODULE: &str = "crates/xml-sec-xmlsec1/src/ffi/version.rs";

/// The `XMLSEC_VERSION_MAJOR`, `_MINOR` and `_SUBMINOR` numbers of a
/// `version.h`.
pub(crate) fn header_version(version_h: &str) -> Result<(u32, u32, u32), String> {
    let number = |name: &str| {
        version_h
            .lines()
            .find_map(|line| {
                let mut words = line.split_whitespace();
                (words.next() == Some("#define") && words.next() == Some(name))
                    .then(|| words.next())
                    .flatten()
            })
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| format!("version.h defines no number {name}"))
    };
    Ok((
        number("XMLSEC_VERSION_MAJOR")?,
        number("XMLSEC_VERSION_MINOR")?,
        number("XMLSEC_VERSION_SUBMINOR")?,
    ))
}

/// The Rust module carrying `version` to the library's version checks.
pub(crate) fn render_version((major, minor, subminor): (u32, u32, u32)) -> String {
    [
        "//! `xmlsec/version.h`: the version of libxmlsec1 the headers are, as".to_owned(),
        "//! `xmlSecCheckVersionExt` compares a caller's against. Generated by".to_owned(),
        "//! `xml-sec-tools xmlsec1-headers`; edits are overwritten.".to_owned(),
        String::new(),
        "/// `XMLSEC_VERSION_MAJOR`, `XMLSEC_VERSION_MINOR`, `XMLSEC_VERSION_SUBMINOR`.".to_owned(),
        format!(
            "pub(crate) const VERSION: (core::ffi::c_int, core::ffi::c_int, core::ffi::c_int) = ({major}, {minor}, {subminor});"
        ),
        String::new(),
    ]
    .join("\n")
}

/// The strings the oracle under `prefix` exports, of those the `ledger`
/// records for the release.
fn oracle_strings(prefix: &Path, ledger: &Value) -> Result<Vec<(String, Vec<u8>)>, Failure> {
    let path = library(prefix);
    let bytes =
        std::fs::read(&path).map_err(|error| format!("read {}: {error}", path.display()))?;
    Ok(exported_strings(&bytes, &declared_strings(ledger)?)?)
}

/// The installed headers of the oracle under `prefix`.
pub(crate) fn source(prefix: &Path) -> PathBuf {
    prefix.join("include/xmlsec1/xmlsec")
}

/// The headers the library ships: every [`adapted`] header of `source` with
/// what the `ledger` records for master ([`complete`]).
pub(crate) fn shipped(source: &Path, ledger: &Value) -> Result<Headers, Failure> {
    let mut headers = Headers::new();
    for header in HEADERS {
        let path = source.join(header);
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("read {}: {error}", path.display()))?;
        let mut text = adapted(&text);
        if header == "xmlsec.h" {
            text = text.replacen(PLATFORMS_INCLUDE.0, PLATFORMS_INCLUDE.1, 1);
        }
        headers.insert(header.to_owned(), text);
    }
    let (platforms, text) = PLATFORMS_HEADER;
    headers.insert(platforms.to_owned(), text.to_owned());
    complete(&mut headers, ledger)?;
    Ok(headers)
}

/// The `headers` whose copy in `target` differs or is missing.
pub(crate) fn differences(headers: &Headers, target: &Path) -> Result<Vec<String>, Failure> {
    let mut different = Vec::new();
    for (header, expected) in headers {
        let path = target.join(header);
        match std::fs::read(&path) {
            Ok(actual) if actual == expected.as_bytes() => {}
            Ok(_) => different.push(header.clone()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                different.push(header.clone());
            }
            Err(error) => return Err(format!("read {}: {error}", path.display()).into()),
        }
    }
    Ok(different)
}

/// Writes `headers` to `target`.
pub(crate) fn write(headers: &Headers, target: &Path) -> Result<(), Failure> {
    std::fs::create_dir_all(target)
        .map_err(|error| format!("create {}: {error}", target.display()))?;
    for (header, text) in headers {
        let path = target.join(header);
        std::fs::write(&path, text)
            .map_err(|error| format!("write {}: {error}", path.display()))?;
    }
    Ok(())
}

/// A declaration of master's that a release header takes over.
struct Addition<'a> {
    header: &'a str,
    text: String,
    /// The preprocessor branches around it, the header's own guard left out.
    conditions: Vec<&'a str>,
}

/// Adds to the release's `headers` what the `ledger` records for master
/// alone: its version, the types it declares in another header, and the
/// functions and macros the library follows. The ledger's items hold each
/// declaration with the preprocessor branches it stands in; it is put at the
/// end of the header master declares it in. A function or macro declared by
/// two headers is declared twice, which C allows; a type is moved instead,
/// since a second `typedef` needs C11.
pub(crate) fn complete(headers: &mut Headers, ledger: &Value) -> Result<(), String> {
    let items = ledger["items"]
        .as_array()
        .ok_or("the ledger has no items")?;
    let of_kind = |kind: &'static str| {
        items
            .iter()
            .filter(move |item| item["kind"] == kind && item["only_in"] == "master")
            .filter_map(|item| Some((item, public_header(item["source"].as_str()?)?)))
    };
    for (item, header) in of_kind("macro").filter(|(_, header)| *header == "version.h") {
        if let Some(text) = headers.get_mut(header) {
            set_macro(text, field(item, "name")?, field(item, "detail")?)?;
        }
    }
    let mut additions = Vec::new();
    for (item, header) in of_kind("enum").chain(of_kind("typedef")) {
        let name = field(item, "name")?;
        let Some(origin) = release_header(items, item) else {
            return Err(format!("{name} is a type of master the release lacks"));
        };
        if origin == header {
            continue;
        }
        if let Some(text) = headers.get_mut(origin) {
            additions.push(Addition {
                header,
                text: take_type(text, name)
                    .ok_or_else(|| format!("{origin} declares no type {name}"))?,
                conditions: conditions(item, header)?,
            });
        }
    }
    for (item, header) in of_kind("macro").chain(of_kind("export-function")) {
        let released = release_header(items, item);
        if header == "version.h"
            || !followed(ledger, item)
            || released == Some(header)
            || item["name"] == include_guard(header)
            || (header == PLATFORMS_HEADER.0 && released == Some("exports.h"))
        {
            continue;
        }
        let (name, detail) = (field(item, "name")?, field(item, "detail")?);
        // The release declares this name as a function-like macro: the
        // parentheses keep the declaration from being read as its use.
        let is_macro = item["kind"] == "export-function"
            && headers
                .values()
                .any(|text| text.contains(&format!("#define {name}(")));
        additions.push(Addition {
            header,
            text: if is_macro {
                detail.replacen(&format!("{name}("), &format!("({name})("), 1)
            } else {
                detail.to_owned()
            },
            conditions: conditions(item, header)?,
        });
    }
    // The types come first: what follows may name them.
    let types = additions.partition_point(|addition| addition.text.contains("typedef "));
    additions[..types].sort_by(by_branch);
    additions[types..].sort_by(by_branch);
    for (header, text) in headers.iter_mut() {
        let own: Vec<&Addition<'_>> = additions
            .iter()
            .filter(|addition| addition.header == header)
            .collect();
        if !own.is_empty() {
            append(text, &own).map_err(|error| format!("{header}: {error}"))?;
        }
    }
    Ok(())
}

fn field<'a>(item: &'a Value, name: &str) -> Result<&'a str, String> {
    item[name]
        .as_str()
        .ok_or_else(|| format!("a ledger item has no {name}"))
}

/// The file name of a generic public header from its place in the donor's
/// source tree, a configure template included; `None` for any other source.
fn public_header(source: &str) -> Option<&str> {
    let name = source.strip_prefix("include/xmlsec/")?;
    let name = name.strip_suffix(".in").unwrap_or(name);
    (!name.contains('/')).then_some(name)
}

/// The header the release declares the item of the same kind and name in.
fn release_header<'a>(items: &'a [Value], item: &Value) -> Option<&'a str> {
    items
        .iter()
        .find(|other| {
            other["kind"] == item["kind"]
                && other["name"] == item["name"]
                && other["only_in"] == "release"
        })
        .and_then(|other| public_header(other["source"].as_str()?))
}

fn followed(ledger: &Value, item: &Value) -> bool {
    item["divergence"]
        .as_str()
        .is_some_and(|name| ledger["divergences"][name]["followed"] == true)
}

/// The macro libxmlsec1 guards `header` against a second inclusion with.
fn include_guard(header: &str) -> String {
    format!("XMLSEC_{}", header.replace('.', "_").to_ascii_uppercase())
}

/// The branches `item` stands in, without the include guard of `header`.
fn conditions<'a>(item: &'a Value, header: &str) -> Result<Vec<&'a str>, String> {
    let guard = format!("#ifndef {}", include_guard(header));
    item["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|condition| {
            condition
                .as_str()
                .ok_or_else(|| "a condition is not text".to_owned())
        })
        .filter(|condition| condition.as_ref().ok() != Some(&guard.as_str()))
        .collect()
}

/// Gives the macro `name` in `text` the value it has in `definition`.
fn set_macro(text: &mut String, name: &str, definition: &str) -> Result<(), String> {
    let value = |line: &str| {
        let rest = line.strip_prefix("#define ")?.trim_start();
        let rest = rest.strip_prefix(name)?;
        rest.starts_with(char::is_whitespace)
            .then(|| rest.trim().to_owned())
    };
    let new = value(definition).ok_or_else(|| format!("{definition} gives {name} no value"))?;
    let line = text
        .lines()
        .find(|line| value(line).is_some())
        .ok_or_else(|| format!("version.h defines no {name}"))?
        .to_owned();
    let old = value(&line).ok_or("a macro without a value")?;
    let kept = &line[..line.trim_end().len() - old.len()];
    *text = text.replacen(&line, &format!("{kept}{new}"), 1);
    Ok(())
}

/// Removes the `typedef` declaring `name`, with the comment before it, from
/// `text` and returns it.
fn take_type(text: &mut String, name: &str) -> Option<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut index = 0;
    while index < lines.len() {
        if !lines[index].starts_with("typedef ") {
            index += 1;
            continue;
        }
        let start = index;
        let mut depth = 0_usize;
        loop {
            let line = lines.get(index)?;
            depth += line.matches('{').count();
            depth = depth.checked_sub(line.matches('}').count())?;
            index += 1;
            if depth == 0 && line.contains(';') {
                break;
            }
        }
        let declared = lines[start..index]
            .concat()
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| word == name);
        if !declared {
            continue;
        }
        let start = if start > 0 && lines[start - 1].trim() == "*/" {
            lines[..start]
                .iter()
                .rposition(|line| line.trim_start().starts_with("/**"))?
        } else {
            start
        };
        let taken = lines[start..index].concat();
        // The blank lines around the declaration leave one behind.
        let blank = lines[..start]
            .last()
            .is_none_or(|line| line.trim().is_empty());
        let after = lines[index..]
            .iter()
            .position(|line| !blank || !line.trim().is_empty())
            .map_or(lines.len(), |skipped| index + skipped);
        *text = [lines[..start].concat(), lines[after..].concat()].concat();
        return Some(taken.trim_end().to_owned());
    }
    None
}

/// Puts `additions` at the end of the `extern "C"` block of `text`.
fn append(text: &mut String, additions: &[&Addition<'_>]) -> Result<(), String> {
    let end = text
        .rfind("#ifdef __cplusplus\n}")
        .ok_or("no end of an extern \"C\" block")?;
    let mut block = String::from(
        "/* Declared in this header since libxmlsec1 1.4; the 1.3 declarations above\n * and in the other headers stay as they are. */\n",
    );
    let mut open: &[&str] = &[];
    for addition in additions {
        change_branch(&mut block, open, &addition.conditions);
        open = &addition.conditions;
        block.push_str(&addition.text);
        block.push('\n');
    }
    change_branch(&mut block, open, &[]);
    block.push('\n');
    text.insert_str(end, &block);
    Ok(())
}

/// The directive of a recorded condition: `if ...`, `elif ...` or `else`.
fn directive(condition: &str) -> &str {
    condition.trim_start_matches('#').trim_start()
}

/// Closes in `block` the branches of `from` that `to` is not in and opens
/// those of `to`. An `#elif` or `#else` recorded after its `#if` goes on with
/// that `#if`, so it opens and closes none of its own.
fn change_branch(block: &mut String, from: &[&str], to: &[&str]) {
    let shared = from.iter().zip(to).take_while(|(a, b)| a == b).count();
    for condition in from[shared..].iter().rev() {
        if directive(condition).starts_with("if") {
            block.push_str("#endif /* ");
            block.push_str(directive(condition));
            block.push_str(" */\n");
        }
    }
    for condition in &to[shared..] {
        block.push('#');
        block.push_str(directive(condition));
        block.push('\n');
    }
}

/// Orders branches so that each `#if` is written once: what stands outside a
/// branch before what stands in it, and an `#if` nested in a branch before
/// the `#elif` or `#else` that ends the branch. A branch that repeats the
/// test of one around it is a fallback for what the others in there left
/// undefined, so it stands after them.
fn by_branch(a: &Addition<'_>, b: &Addition<'_>) -> Ordering {
    fn keys<'k>(conditions: &'k [&str]) -> impl Iterator<Item = (bool, bool, &'k str)> {
        conditions.iter().enumerate().map(|(index, condition)| {
            let own = directive(condition);
            let repeats = conditions[..index]
                .iter()
                .any(|outer| directive(outer) == own);
            (!own.starts_with("if"), repeats, own)
        })
    }
    keys(&a.conditions).cmp(keys(&b.conditions))
}

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), Failure> {
    let check = match (args.next().as_deref(), args.next()) {
        (None, None) => false,
        (Some("--check"), None) => true,
        _ => {
            return Err(Failure {
                code: 2,
                message: "usage: xml-sec-tools xmlsec1-headers [--check] (reads XMLSEC1_PREFIX)"
                    .into(),
            });
        }
    };
    let prefix = std::env::var_os("XMLSEC1_PREFIX")
        .map(PathBuf::from)
        .ok_or("XMLSEC1_PREFIX must name the installed libxmlsec1 oracle")?;
    let ledger = std::fs::read_to_string(root().join(LEDGER))
        .map_err(|error| format!("read {LEDGER}: {error}"))?;
    let ledger: Value =
        serde_json::from_str(&ledger).map_err(|error| format!("parse {LEDGER}: {error}"))?;
    if check {
        check_against(&prefix, &ledger, &root().join(TARGET))
    } else {
        generate(&prefix, &ledger, &root().join(TARGET))
    }
}

/// Refuses an oracle under `prefix` that is not the release: master's public
/// headers have neither the structures nor the string variables.
fn require_release(prefix: &Path) -> Result<(), Failure> {
    if installed_build(prefix)? == "release" {
        Ok(())
    } else {
        Err(format!(
            "{} is not the newest libxmlsec1 release, which the headers are generated from; the ledger check covers master",
            prefix.display()
        )
        .into())
    }
}

/// Writes the headers for the oracle under `prefix` to `target`, and every
/// generated file.
pub(crate) fn generate(prefix: &Path, ledger: &Value, target: &Path) -> Result<(), Failure> {
    require_release(prefix)?;
    // Read from the oracle before the first write: an oracle that cannot be
    // read must not leave its headers beside files of another build.
    let headers = shipped(&source(prefix), ledger)?;
    let generated = generated(prefix, &headers, ledger)?;
    write(&headers, target)?;
    for (path, text) in generated {
        std::fs::write(&path, text)
            .map_err(|error| format!("write {}: {error}", path.display()))?;
    }
    Ok(())
}

/// `--check` against the oracle under `prefix`: the headers in `target` and
/// every generated file.
pub(crate) fn check_against(prefix: &Path, ledger: &Value, target: &Path) -> Result<(), Failure> {
    require_release(prefix)?;
    let headers = shipped(&source(prefix), ledger)?;
    let different = differences(&headers, target)?;
    if !different.is_empty() {
        return Err(format!(
            "{} differs from what {} and {LEDGER} generate: {different:?}",
            target.display(),
            prefix.display()
        )
        .into());
    }
    for (path, expected) in &generated(prefix, &headers, ledger)? {
        let current = std::fs::read_to_string(path).unwrap_or_default();
        if current != *expected {
            return Err(format!(
                "{} differs from what {} generates",
                path.display(),
                prefix.display()
            )
            .into());
        }
    }
    Ok(())
}

/// Each file generated from the oracle under `prefix`, with its text: the
/// string table, and the version module and the package manifest, which carry
/// the version of the shipped `headers`.
fn generated(
    prefix: &Path,
    headers: &Headers,
    ledger: &Value,
) -> Result<[(PathBuf, String); 3], Failure> {
    let strings = render(&oracle_strings(prefix, ledger)?);
    let version = header_version(headers.get("version.h").ok_or("no version.h")?)?;
    let module = render_version(version);
    let manifest =
        crate::c_package::versioned_manifest(&crate::c_package::xmlsec1_manifest()?, version)?;
    Ok([
        (root().join(STRINGS), strings),
        (root().join(VERSION_MODULE), module),
        (root().join(crate::c_package::XMLSEC1_MANIFEST), manifest),
    ])
}
