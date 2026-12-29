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
//! library exports under the same names, read from its shared library; its
//! `version.h` numbers become the crate's version module and the `Version:`
//! line of its pkg-config template.
//! Without arguments the command writes the headers and generates the string
//! table from the oracle installed under `XMLSEC1_PREFIX`; `--check` fails on
//! any difference. Backend headers (`xmlsec/openssl/...`) are not part of the
//! generic tier.
//!
//! The headers follow libxmlsec1 master, so they are generated from and
//! checked against a master build, or against a release the ledger records no
//! divergence from master for. Against any other release `--check` compares
//! the string constants both export: their bytes are the same, except the
//! identifiers the ledger records as divergent; the rest of the release's
//! surface is checked by the ledger.

use crate::repo::{Failure, root};
use object::{NameOrOrdinal, Object as _, ObjectSection as _};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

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
/// version numbers, while the struct layouts follow libxmlsec1 master, so it
/// promises no binary compatibility; a signature context keeps state of its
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
        " * @brief Checks if the loaded library version is the caller's.",
    ),
    (
        " * @details Macro. Returns 1 if the loaded xmlsec library version is ABI compatible with",
        " * @details Macro. Compares version numbers only, not struct layouts: rebuild the caller with the library it runs against. Returns 1 if the loaded xmlsec library version is the same as",
    ),
    (
        "    xmlSecCheckVersionABICompatible  /**< the version should be ABI compatible. */",
        "    xmlSecCheckVersionABICompatible  /**< the version should match exactly; struct layouts are not compared. */",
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

/// `header` with libxml2's includes replaced by one include of the tree
/// header, every declaration of a [`NOT_OFFERED`] function replaced by a
/// comment saying so, every [`FIELD_READS`] line read through the accessor,
/// every [`DOC_EDITS`] line restated, every [`CALLER_NOTES`] comment put
/// before its declaration and every [`ABI_EDITS`] declaration given the
/// library's types.
pub(crate) fn adapted(header: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(header).map_err(|_| "a header is not UTF-8")?;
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
            .find(|(original, _)| *original == body)
        {
            lines.push(format!("{replacement}{}", &line[body.len()..]));
            continue;
        }
        lines.push(line.to_owned());
    }
    Ok(lines.concat().into_bytes())
}

/// Where the crate keeps its copy.
pub(crate) const TARGET: &str = "crates/xml-sec-xmlsec1/include/xmlsec";
/// The generated string table of the crate.
pub(crate) const STRINGS: &str = "crates/xml-sec-xmlsec1/src/ffi/strings.rs";
/// The ledger listing every exported string constant.
pub(crate) const LEDGER: &str = "compatibility/libxmlsec1.json";

/// Whether a ledger `item` is one `build` (`release` or `master`) declares:
/// an item both builds share, or one of that build only.
fn in_build(item: &Value, build: &str) -> bool {
    item.get("only_in")
        .and_then(Value::as_str)
        .is_none_or(|only| only == build)
}

/// The string constants the ledger records as exported variables of `build`.
pub(crate) fn declared_strings(ledger: &str, build: &str) -> Result<Vec<String>, String> {
    let ledger: Value =
        serde_json::from_str(ledger).map_err(|error| format!("parse {LEDGER}: {error}"))?;
    let mut names: Vec<String> = ledger["items"]
        .as_array()
        .ok_or("the ledger has no items")?
        .iter()
        .filter(|item| item["kind"] == "export-variable" && in_build(item, build))
        .filter_map(|item| item["name"].as_str().map(str::to_owned))
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

/// The identifiers whose value the ledger records as differing between the
/// builds: the algorithm URIs and wire strings of one build only.
pub(crate) fn divergent_identifiers(ledger: &str) -> Result<Vec<String>, String> {
    let ledger: Value =
        serde_json::from_str(ledger).map_err(|error| format!("parse {LEDGER}: {error}"))?;
    let mut names: Vec<String> = ledger["items"]
        .as_array()
        .ok_or("the ledger has no items")?
        .iter()
        .filter(|item| {
            (item["kind"] == "algorithm-uri" || item["kind"] == "wire-string")
                && item.get("only_in").is_some()
        })
        .filter_map(|item| item["name"].as_str().map(str::to_owned))
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

/// The build an oracle of `build` is compared as: a release for which the
/// `ledger` records no divergence from master is master's form, so nothing is
/// left out of its comparison.
pub(crate) fn compared_as<'b>(build: &'b str, ledger: &str) -> Result<&'b str, String> {
    let ledger: Value =
        serde_json::from_str(ledger).map_err(|error| format!("parse {LEDGER}: {error}"))?;
    let divergences = ledger["divergences"]
        .as_object()
        .ok_or("the ledger has no divergences")?;
    Ok(if divergences.is_empty() {
        "master"
    } else {
        build
    })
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

/// The strings of the release `release` that the generated `table` exports
/// with other bytes or not at all, leaving out the `divergent` identifiers
/// and the names the ledger does not record for master (`master` lists those
/// it does), which master removed. Which strings must be exported comes from
/// the ledger, not from the table under test.
pub(crate) fn changed_strings(
    table: &str,
    release: &[(String, Vec<u8>)],
    master: &[String],
    divergent: &[String],
) -> Vec<String> {
    release
        .iter()
        .filter(|(name, _)| !divergent.contains(name) && master.contains(name))
        .filter(|(name, bytes)| !table.contains(&render_entry(name, bytes)))
        .map(|(name, _)| name.clone())
        .collect()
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

/// The strings the `build` oracle under `prefix` exports, of those the
/// `ledger` records for that build.
fn oracle_strings(
    prefix: &Path,
    build: &str,
    ledger: &str,
) -> Result<Vec<(String, Vec<u8>)>, Failure> {
    let path = library(prefix);
    let bytes =
        std::fs::read(&path).map_err(|error| format!("read {}: {error}", path.display()))?;
    Ok(exported_strings(&bytes, &declared_strings(ledger, build)?)?)
}

/// `--check` against a release the `ledger` records divergences for: the
/// strings both export carry the same bytes, but for the identifiers it
/// records as divergent.
fn check_release(prefix: &Path, ledger: &str) -> Result<(), Failure> {
    let table = std::fs::read_to_string(root().join(STRINGS))
        .map_err(|error| format!("read {STRINGS}: {error}"))?;
    let changed = changed_strings(
        &table,
        &oracle_strings(prefix, "release", ledger)?,
        &declared_strings(ledger, "master")?,
        &divergent_identifiers(ledger)?,
    );
    if changed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{STRINGS} exports other bytes than the release {}, or none, for {changed:?}; record the divergence in the ledger or follow it",
            prefix.display()
        )
        .into())
    }
}

/// The installed headers of the oracle under `prefix`.
pub(crate) fn source(prefix: &Path) -> PathBuf {
    prefix.join("include/xmlsec1/xmlsec")
}

/// Headers whose copy in `target` differs from the [`adapted`] header of
/// `source`, or is missing in either directory.
pub(crate) fn differences(source: &Path, target: &Path) -> Result<Vec<String>, Failure> {
    let mut different = Vec::new();
    for header in HEADERS {
        let read = |dir: &Path| {
            let path = dir.join(header);
            match std::fs::read(&path) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(Failure::from(format!("read {}: {error}", path.display()))),
            }
        };
        let expected = read(source)?.map(|bytes| adapted(&bytes)).transpose()?;
        let actual = read(target)?;
        if expected.is_none() || expected != actual {
            different.push(header.to_owned());
        }
    }
    Ok(different)
}

/// Writes the [`adapted`] copy of every header of `source` to `target`.
pub(crate) fn copy(source: &Path, target: &Path) -> Result<(), Failure> {
    std::fs::create_dir_all(target)
        .map_err(|error| format!("create {}: {error}", target.display()))?;
    for header in HEADERS {
        let from = source.join(header);
        let to = target.join(header);
        let bytes =
            std::fs::read(&from).map_err(|error| format!("read {}: {error}", from.display()))?;
        std::fs::write(&to, adapted(&bytes)?)
            .map_err(|error| format!("write {}: {error}", to.display()))?;
    }
    Ok(())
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
    if check {
        return check_against(&prefix, &ledger);
    }
    if compared_as(&installed_build(&prefix)?, &ledger)? == "release" {
        return Err(
            "the headers follow libxmlsec1 master: generate them from a master build".into(),
        );
    }
    generate(&prefix, &ledger, &root().join(TARGET))
}

/// Writes the headers of the oracle under `prefix` to `target`, and every
/// generated file.
pub(crate) fn generate(prefix: &Path, ledger: &str, target: &Path) -> Result<(), Failure> {
    // Read from the oracle before the first write: an oracle that cannot be
    // read must not leave its headers beside files of another build.
    let generated = generated(prefix, ledger)?;
    copy(&source(prefix), target)?;
    for (path, text) in generated {
        std::fs::write(&path, text)
            .map_err(|error| format!("write {}: {error}", path.display()))?;
    }
    Ok(())
}

/// `--check` against the oracle under `prefix`: the headers and every
/// generated file, or only the shared strings of a release the `ledger`
/// records divergences for.
pub(crate) fn check_against(prefix: &Path, ledger: &str) -> Result<(), Failure> {
    if compared_as(&installed_build(prefix)?, ledger)? == "release" {
        return check_release(prefix, ledger);
    }
    let source = source(prefix);
    let different = differences(&source, &root().join(TARGET))?;
    if !different.is_empty() {
        return Err(format!("{TARGET} differs from {}: {different:?}", source.display()).into());
    }
    for (path, expected) in &generated(prefix, ledger)? {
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
/// string table, the version module and the package manifest.
fn generated(prefix: &Path, ledger: &str) -> Result<[(PathBuf, String); 3], Failure> {
    let strings = render(&oracle_strings(prefix, "master", ledger)?);
    let version_h = source(prefix).join("version.h");
    let version = header_version(
        &std::fs::read_to_string(&version_h)
            .map_err(|error| format!("read {}: {error}", version_h.display()))?,
    )?;
    let module = render_version(version);
    let manifest =
        crate::c_package::versioned_manifest(&crate::c_package::xmlsec1_manifest()?, version)?;
    Ok([
        (root().join(STRINGS), strings),
        (root().join(VERSION_MODULE), module),
        (root().join(crate::c_package::XMLSEC1_MANIFEST), manifest),
    ])
}
