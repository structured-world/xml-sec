use super::layout::{Body, Member, enum_members, parse_output, probe_source, struct_members};
use super::ownership::{Rules, classify, signature};
use super::symbols::{Export, Kind, library};
use super::{LedgerEntry, Upstream};
use crate::builds::Build;
use std::collections::{BTreeMap, BTreeSet};

fn names(members: &[Member]) -> Vec<&str> {
    members
        .iter()
        .map(|member| match member {
            Member::Name(name) | Member::Directive(name) => name.as_str(),
        })
        .collect()
}

/// Every declarator form the public structs use yields its member, and a
/// conditional member keeps its directives so the probe sees the configured set.
#[test]
fn struct_members_follow_declarators_and_directives() {
    let header = "struct _Other { int x; };\n\
        struct _Sample {\n\
            void* userData; /**< comment; with a semicolon */\n\
            int (*callback)(int a, int b);\n\
            xmlSecByte data[16];\n\
            unsigned int first, second;\n\
        #ifndef XMLSEC_NO_X509\n\
            time_t when;\n\
        #endif /* XMLSEC_NO_X509 */\n\
        };\n";
    let members = struct_members(header, "_Sample").expect("parse");
    assert_eq!(
        names(&members),
        [
            "userData",
            "callback",
            "data",
            "first",
            "second",
            "#ifndef XMLSEC_NO_X509",
            "when",
            "#endif",
        ]
    );
    assert!(matches!(members[5], Member::Directive(_)));
}

/// The tuple records the libxmlsec1 build's own defines only: a dependency's
/// define the host adds (Fedora's libxml2 `WITH_GZFILEOP`) would make the
/// baseline depend on the machine that generated it.
#[test]
fn the_tuple_keeps_only_the_libxmlsec1_defines() {
    let cflags = [
        "-I/usr/include/libxml2",
        "-DWITH_GZFILEOP",
        "-DXMLSEC_NO_GOST=1",
        "-DXMLSEC_CRYPTO_DYNAMIC_LOADING=1",
        "-pthread",
    ]
    .map(str::to_owned);
    assert_eq!(
        super::tuple_defines(&cflags),
        ["-DXMLSEC_CRYPTO_DYNAMIC_LOADING=1", "-DXMLSEC_NO_GOST=1"]
    );
}

/// A member marked deprecated keeps its own name: the marker written after
/// the declarator is an attribute, not the member.
#[test]
fn a_deprecated_member_keeps_its_name() {
    let header = "struct _Sample {\n\
            void* getIdentifier XMLSEC_DEPRECATED_MEMBER; /**< deprecated */\n\
            xmlSecPtrList list XMLSEC_DEPRECATED_MEMBER;\n\
            int (*load)(int a) XMLSEC_DEPRECATED_MEMBER;\n\
        };\n";
    let members = struct_members(header, "_Sample").expect("parse");
    assert_eq!(names(&members), ["getIdentifier", "list", "load"]);
}

/// A missing struct, a nested definition and a member without a terminator
/// are errors, not an empty or partial layout.
#[test]
fn struct_members_refuse_what_they_cannot_measure() {
    let missing = struct_members("struct _A { int a; };", "_B").expect_err("missing");
    assert!(missing.contains("no definition of struct _B"), "{missing}");
    let nested =
        struct_members("struct _A { struct { int b; } inner; };", "_A").expect_err("nested");
    assert!(nested.contains("nested definitions"), "{nested}");
    let open = struct_members("struct _A { int a; int b };", "_A").expect_err("open");
    assert!(open.contains("member without a terminator"), "{open}");
}

/// Enumerators with and without values, and a last one without a comma.
#[test]
fn enum_members_read_every_enumerator() {
    let header = "typedef enum { ignored } Other;\n\
        typedef enum {\n\
            xmlSecFirst = 0, /* comment, with a comma */\n\
            xmlSecSecond,\n\
        #ifndef XMLSEC_NO_X\n\
            xmlSecThird = (1 << 2)\n\
        #endif\n\
        } xmlSecSample;\n";
    let members = enum_members(header, "xmlSecSample").expect("parse");
    assert_eq!(
        names(&members),
        [
            "xmlSecFirst",
            "xmlSecSecond",
            "#ifndef XMLSEC_NO_X",
            "xmlSecThird",
            "#endif"
        ]
    );
    let missing = enum_members(header, "xmlSecAbsent").expect_err("missing");
    assert!(
        missing.contains("no definition of enum xmlSecAbsent"),
        "{missing}"
    );
}

fn body(name: &str, members: &[&str]) -> Body {
    Body {
        name: name.to_owned(),
        members: members
            .iter()
            .map(|member| Member::Name((*member).to_owned()))
            .collect(),
    }
}

const MODEL: &str = "D pointer 8\nD long 8\nD size_t 8\nD time_t 8\n";

/// The probe's lines become the layout in declaration order.
#[test]
fn probe_output_becomes_layouts_and_values() {
    let structs = [body("_S", &["a", "b"])];
    let enums = [body("E", &["One", "Two"])];
    let output = format!("{MODEL}S _S 16 8\nF _S a 0 4\nF _S b 8 8\nE E One 0\nE E Two -1\n");
    let probe = parse_output(&output, &structs, &enums).expect("parse");
    let json =
        serde_json::to_value((&probe.structs, &probe.enums, &probe.data_model)).expect("serialize");
    assert_eq!(
        json,
        serde_json::json!([
            [{"name": "_S", "size": 16, "align": 8, "fields": [
                {"name": "a", "offset": 0, "size": 4},
                {"name": "b", "offset": 8, "size": 8}
            ]}],
            [{"name": "E", "values": [{"name": "One", "value": 0}, {"name": "Two", "value": -1}]}],
            {"pointer": 8, "long": 8, "size_t": 8, "time_t": 8}
        ])
    );
}

/// A struct the probe did not measure, an unknown line, a field before its
/// struct and a missing data-model size each fail.
#[test]
fn probe_output_must_be_complete_and_known() {
    let structs = [body("_S", &["a"])];
    let missing = parse_output(MODEL, &structs, &[])
        .err()
        .expect("missing struct");
    assert!(missing.contains("did not measure struct _S"), "{missing}");
    let unknown = parse_output(&format!("{MODEL}X y\n"), &[], &[])
        .err()
        .expect("unknown");
    assert!(
        unknown.contains("unexpected probe output line"),
        "{unknown}"
    );
    let early = parse_output(&format!("{MODEL}F _S a 0 4\n"), &structs, &[])
        .err()
        .expect("early field");
    assert!(early.contains("before its struct"), "{early}");
    let model = parse_output("D pointer 8\n", &[], &[])
        .err()
        .expect("model");
    assert!(model.contains("sizeof long"), "{model}");
}

/// The probe repeats directives verbatim and measures every named member.
#[test]
fn probe_source_measures_every_member() {
    let structs = [Body {
        name: "_S".to_owned(),
        members: vec![
            Member::Name("a".to_owned()),
            Member::Directive("#ifndef XMLSEC_NO_X".to_owned()),
            Member::Name("b".to_owned()),
            Member::Directive("#endif".to_owned()),
        ],
    }];
    let source = probe_source(&["xmlsec.h".to_owned()], &structs, &[body("E", &["One"])]);
    assert!(source.starts_with("/* Generated"));
    assert!(source.contains("#define XMLSEC_PRIVATE 1\n"));
    // Deprecated members are measured too; the warning on their use would
    // fail the probe's build otherwise.
    assert!(source.contains("#define XMLSEC_DEPRECATED_MEMBER\n"));
    assert!(source.contains("#include <xmlsec/xmlsec.h>\n"));
    assert!(source.contains(
        "LAYOUT_STRUCT(_S);\nLAYOUT_FIELD(_S, a);\n#ifndef XMLSEC_NO_X\nLAYOUT_FIELD(_S, b);\n#endif\n"
    ));
    assert!(source.contains("LAYOUT_VALUE(E, One);\n"));
}

fn export(name: &str, kind: Kind) -> Export {
    Export {
        name: name.to_owned(),
        kind,
        size: (kind == Kind::Data).then_some(8),
    }
}

/// Own exports are listed with their declaration or none; foreign ones, the
/// surface of the OpenSSL the oracle embeds, leave no trace, so the baseline
/// holds whichever OpenSSL release or head the oracle was built against.
#[test]
fn symbols_split_own_and_foreign_exports() {
    let declared = BTreeMap::from([("xmlSecDeclared", "export-function")]);
    let first = library(
        "libxmlsec1",
        vec![
            export("xmlSecInternal", Kind::Function),
            export("OPENSSL_free", Kind::Function),
            export("xmlSecDeclared", Kind::Function),
            export("BIO_new", Kind::Function),
        ],
        &declared,
    )
    .expect("library");
    let json = serde_json::to_value(&first).expect("serialize");
    assert_eq!(json["symbols"][0]["name"], "xmlSecDeclared");
    assert_eq!(json["symbols"][0]["declaration"], "export-function");
    assert_eq!(json["symbols"][1]["name"], "xmlSecInternal");
    assert!(json["symbols"][1].get("declaration").is_none());
    assert_eq!(json["symbols"].as_array().map(Vec::len), Some(2));
    let other_openssl = library(
        "libxmlsec1",
        vec![
            export("xmlSecDeclared", Kind::Function),
            export("EVP_new_in_a_later_openssl", Kind::Function),
            export("xmlSecInternal", Kind::Function),
        ],
        &declared,
    )
    .expect("library");
    let other = serde_json::to_value(&other_openssl).expect("serialize");
    assert_eq!(json, other);

    let duplicate = library(
        "libxmlsec1",
        vec![
            export("xmlSecA", Kind::Function),
            export("xmlSecA", Kind::Data),
        ],
        &declared,
    )
    .err()
    .expect("duplicate");
    assert!(
        duplicate.contains("xmlSecA is exported twice"),
        "{duplicate}"
    );
}

/// The return type, parameter names and pointer parameters of a declaration.
#[test]
fn signatures_split_return_type_and_parameters() {
    let pointers = BTreeSet::from(["xmlSecKeyDataId".to_owned()]);
    let parsed = signature(
        "xmlSecKeyAdoptData",
        "XMLSEC_EXPORT int xmlSecKeyAdoptData (xmlSecKeyPtr key, xmlSecKeyDataId id, int (*cb)(void* a, int b), const xmlChar* names[], int count);",
        &pointers,
    )
    .expect("signature");
    assert_eq!(parsed.return_type, "int");
    let parameters: Vec<(&str, bool)> = parsed
        .parameters
        .iter()
        .map(|parameter| (parameter.name.as_str(), parameter.pointer))
        .collect();
    assert_eq!(
        parameters,
        [
            ("key", true),
            ("id", true),
            ("cb", true),
            ("names", true),
            ("count", false)
        ]
    );
    let none = signature(
        "xmlSecKeyCreate",
        "XMLSEC_EXPORT xmlSecKeyPtr xmlSecKeyCreate (void);",
        &pointers,
    )
    .expect("signature");
    assert_eq!(none.return_type, "xmlSecKeyPtr");
    assert!(none.parameters.is_empty());
}

/// A writable pointer to any pointer typedef of the ledger is an output, not
/// only the typedefs a fixed list names; a `const` one is not.
#[test]
fn signatures_mark_writable_pointer_typedef_parameters_as_outputs() {
    let pointers = BTreeSet::from(["xmlSecKeyStoreId".to_owned()]);
    let parsed = signature(
        "xmlSecStoreIds",
        "XMLSEC_EXPORT int xmlSecStoreIds (xmlSecKeyStoreId* ids, const xmlSecKeyStoreId* known, xmlSecKeyStoreId id);",
        &pointers,
    )
    .expect("signature");
    let outputs: Vec<(&str, bool)> = parsed
        .parameters
        .iter()
        .map(|parameter| (parameter.name.as_str(), parameter.output))
        .collect();
    assert_eq!(outputs, [("ids", true), ("known", false), ("id", false)]);
}

/// Constness counts at the level written through: `const xmlChar **` is a
/// writable cursor over constant characters, `xmlChar * const *` is not.
#[test]
fn signatures_check_constness_at_the_written_pointer() {
    let parsed = signature(
        "xmlSecRead",
        "XMLSEC_EXPORT int xmlSecRead (const xmlChar **in, xmlChar * const *fixed, const char* const* names, xmlChar ** out);",
        &BTreeSet::new(),
    )
    .expect("signature");
    let outputs: Vec<(&str, bool)> = parsed
        .parameters
        .iter()
        .map(|parameter| (parameter.name.as_str(), parameter.output))
        .collect();
    assert_eq!(
        outputs,
        [
            ("in", true),
            ("fixed", false),
            ("names", false),
            ("out", true)
        ]
    );
}

fn entry(kind: &str, name: &str, detail: &str) -> LedgerEntry {
    LedgerEntry {
        kind: kind.to_owned(),
        name: name.to_owned(),
        source: "include/xmlsec/keys.h".to_owned(),
        detail: detail.to_owned(),
        only_in: None,
    }
}

fn versions() -> Upstream {
    Upstream {
        project: "libxmlsec1".into(),
        repository: "https://github.com/lsh123/xmlsec".into(),
        versions: crate::builds::Versions {
            release: "1.3.13".into(),
            master: "1.3.14".into(),
        },
    }
}

/// One build's side with one struct, one define and one symbol.
fn side_with(layout: u64, define: &str, symbol: &str) -> serde_json::Value {
    serde_json::json!({
        "tuple": {
            "os": "linux", "object_format": "elf", "architecture": "x86_64",
            "data_model": {"pointer": 8}, "crypto": "openssl",
            "defines": [{"define": define}],
        },
        "libraries": [{"name": "libxmlsec1", "symbols": [{"name": symbol, "kind": "function"}]}],
        "structs": [{"name": "_xmlSecKey", "size": layout}],
        "enums": [],
        "functions": [],
    })
}

#[test]
fn a_baseline_regenerated_from_either_build_is_the_same() {
    // Generating the master side with the release side committed, and then
    // checking the release side against that, must give identical bytes:
    // each run regenerates its build and reads the other back.
    let release = side_with(40, "-DXMLSEC_A", "xmlSecShared");
    let master = side_with(48, "-DXMLSEC_A", "xmlSecAdded");
    let first = super::snapshot(&versions(), Build::Release, &release, None).unwrap();
    // The master side is not measured yet.
    assert_eq!(first["upstream"]["master"], serde_json::Value::Null);
    let second = super::snapshot(
        &versions(),
        Build::Master,
        &master,
        Some((&super::side_of(&first, Build::Release).unwrap(), "1.3.13")),
    )
    .unwrap();
    let again = super::snapshot(
        &versions(),
        Build::Release,
        &release,
        Some((&super::side_of(&second, Build::Master).unwrap(), "1.3.14")),
    )
    .unwrap();
    assert_eq!(second, again);
    // The struct whose layout changed is recorded per build; the define both
    // have is recorded once; each build's symbol names it.
    assert_eq!(
        second["structs"],
        serde_json::json!([
            {"name": "_xmlSecKey", "size": 40, "only_in": "release"},
            {"name": "_xmlSecKey", "size": 48, "only_in": "master"},
        ])
    );
    assert_eq!(
        second["tuple"]["defines"],
        serde_json::json!([{"define": "-DXMLSEC_A"}])
    );
    assert_eq!(
        second["libraries"][0]["symbols"],
        serde_json::json!([
            {"kind": "function", "name": "xmlSecAdded", "only_in": "master"},
            {"kind": "function", "name": "xmlSecShared", "only_in": "release"},
        ])
    );
}

#[test]
fn builds_measured_on_different_platforms_are_refused() {
    // The platform is the runner's; a baseline mixing two would compare
    // layouts no consumer sees together.
    let release = side_with(40, "-DXMLSEC_A", "xmlSecShared");
    let mut master = side_with(40, "-DXMLSEC_A", "xmlSecShared");
    master["tuple"]["architecture"] = serde_json::json!("aarch64");
    let error = super::snapshot(
        &versions(),
        Build::Master,
        &master,
        Some((&release, "1.3.13")),
    )
    .unwrap_err();
    assert!(error.contains("architecture"), "{error}");
}

/// A side kept from the committed baseline keeps the version it was measured
/// at: when the ledger moves to a new release, regenerating master does not
/// label the old release measurements with the new release's version.
#[test]
fn a_kept_side_keeps_the_version_it_was_measured_at() {
    let release = side_with(40, "-DXMLSEC_A", "xmlSecShared");
    let master = side_with(48, "-DXMLSEC_A", "xmlSecAdded");
    let mut moved = versions();
    moved.versions.release = "1.3.14".into();
    moved.versions.master = "1.3.15".into();
    let regenerated =
        super::snapshot(&moved, Build::Master, &master, Some((&release, "1.3.13"))).unwrap();
    assert_eq!(regenerated["upstream"]["release"], "1.3.13");
    assert_eq!(regenerated["upstream"]["master"], "1.3.15");
}

fn ledger() -> Vec<LedgerEntry> {
    vec![
        entry(
            "typedef",
            "xmlSecKeyPtr",
            "typedef struct _xmlSecKey xmlSecKey, *xmlSecKeyPtr;",
        ),
        entry(
            "export-function",
            "xmlSecKeyCreate",
            "XMLSEC_EXPORT xmlSecKeyPtr xmlSecKeyCreate (void);",
        ),
        entry(
            "export-function",
            "xmlSecKeyDestroy",
            "XMLSEC_EXPORT void xmlSecKeyDestroy (xmlSecKeyPtr key);",
        ),
        entry(
            "export-function",
            "xmlSecKeyGetName",
            "XMLSEC_EXPORT const xmlChar* xmlSecKeyGetName (xmlSecKeyPtr key);",
        ),
        entry(
            "export-function",
            "xmlSecKeyAdoptName",
            "XMLSEC_EXPORT int xmlSecKeyAdoptName (xmlSecKeyPtr key, xmlChar* name);",
        ),
        entry(
            "export-function",
            "xmlSecKeyWrite",
            "XMLSEC_EXPORT int xmlSecKeyWrite (xmlSecKeyPtr key, xmlSecByte** buf, const xmlChar** names);",
        ),
    ]
}

fn exported(ledger: &[LedgerEntry]) -> Vec<super::symbols::Library> {
    let declared: BTreeMap<&str, &str> = ledger
        .iter()
        .filter(|item| item.kind == "export-function")
        .map(|item| (item.name.as_str(), "export-function"))
        .collect();
    let exports = declared
        .keys()
        .map(|name| export(name, Kind::Function))
        .collect();
    vec![library("libxmlsec1", exports, &declared).expect("library")]
}

fn rules(json: serde_json::Value) -> Rules {
    serde_json::from_value(json).expect("rules")
}

/// A known other build that exports and declares nothing, so staleness is
/// judged against this build alone.
fn alone() -> super::ownership::OtherBuild<'static> {
    super::ownership::OtherBuild {
        ledger: Vec::new(),
        functions: BTreeSet::new(),
        undeclared: BTreeSet::new(),
    }
}

fn base_rules() -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "external_releases": ["xmlFree"],
        "returns": [
            {"id": "create", "name_regex": "Create$", "returns": {"kind": "owned", "release": "{type}Destroy"}, "rationale": "constructors"},
            {"id": "getter", "name_regex": "Get", "returns": {"kind": "borrowed", "owner": "$first"}, "rationale": "getters"}
        ],
        "outputs": [
            {"id": "written", "names": ["xmlSecKeyWrite"], "parameter": "buf", "gives": {"kind": "owned", "release": "xmlFree"}, "rationale": "writers"},
            {"id": "name-arrays", "names": ["xmlSecKeyWrite"], "parameter": "names", "gives": {"kind": "input"}, "rationale": "read-only name arrays"}
        ],
        "adopts": [
            {"id": "adopt", "name_regex": "Adopt", "parameters": ["$last-pointer"], "rationale": "adopters"}
        ],
        "unmarked_exports": []
    })
}

/// Every exported symbol is declared with an export marker or listed as an
/// unmarked export with a rationale; a listing must name an undeclared export.
#[test]
fn ownership_requires_every_export_to_be_declared_or_listed() {
    let ledger = ledger();
    let mut libraries = exported(&ledger);
    let declared: BTreeMap<&str, &str> = ledger
        .iter()
        .filter(|item| item.kind == "export-function")
        .map(|item| (item.name.as_str(), "export-function"))
        .collect();
    let mut exports: Vec<_> = declared
        .keys()
        .map(|name| export(name, Kind::Function))
        .collect();
    exports.push(export("xmlSecKeyHelper", Kind::Function));
    libraries[0] = library("libxmlsec1", exports, &declared).expect("library");

    let error = classify(&rules(base_rules()), &ledger, &libraries, Some(&alone()))
        .err()
        .expect("undeclared");
    assert!(
        error.contains("exports without a declaration: xmlSecKeyHelper"),
        "{error}"
    );

    let mut listed = base_rules();
    listed["unmarked_exports"] = serde_json::json!([
        {"id": "helpers", "names": ["xmlSecKeyHelper"], "rationale": "private helper"}
    ]);
    classify(&rules(listed.clone()), &ledger, &libraries, Some(&alone())).expect("listed");

    let mut declared_listing = listed.clone();
    declared_listing["unmarked_exports"][0]["names"] =
        serde_json::json!(["xmlSecKeyHelper", "xmlSecKeyDestroy"]);
    let error = classify(
        &rules(declared_listing),
        &ledger,
        &libraries,
        Some(&alone()),
    )
    .err()
    .expect("declared listing");
    assert!(
        error.contains("unmarked exports that are declared or not exported: xmlSecKeyDestroy"),
        "{error}"
    );

    let mut silent = listed;
    silent["unmarked_exports"][0]["rationale"] = " ".into();
    let error = classify(&rules(silent), &ledger, &libraries, Some(&alone()))
        .err()
        .expect("rationale");
    assert!(error.contains("helpers gives no rationale"), "{error}");
}

/// One rules file serves both builds: an unmarked export only the other build
/// exports is not stale, nor is a rule only the other build's functions use;
/// both are stale once neither build needs them, and nothing is judged
/// before the other build was ever measured.
#[test]
fn staleness_is_judged_over_both_builds() {
    let ledger = ledger();
    let libraries = exported(&ledger);
    let mut rules_value = base_rules();
    rules_value["unmarked_exports"] = serde_json::json!([
        {"id": "helpers", "names": ["xmlSecOtherHelper"], "rationale": "a helper of the other build"}
    ]);
    rules_value["returns"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"id": "other-only", "names": ["xmlSecOtherOnly"], "returns": {"kind": "static"}, "rationale": "a function of the other build"}));
    let other_entry = entry(
        "export-function",
        "xmlSecOtherOnly",
        "XMLSEC_EXPORT const xmlChar* xmlSecOtherOnly (void);",
    );
    let other = super::ownership::OtherBuild {
        ledger: vec![&other_entry],
        functions: BTreeSet::from(["xmlSecOtherOnly".to_owned()]),
        undeclared: BTreeSet::from(["xmlSecOtherHelper".to_owned()]),
    };
    classify(
        &rules(rules_value.clone()),
        &ledger,
        &libraries,
        Some(&other),
    )
    .expect("the other build needs both");
    // Without the other build's needs both are stale.
    let error = classify(
        &rules(rules_value.clone()),
        &ledger,
        &libraries,
        Some(&alone()),
    )
    .err()
    .expect("stale");
    assert!(error.contains("xmlSecOtherHelper"), "{error}");
    let without_helper = {
        let mut value = rules_value.clone();
        value["unmarked_exports"] = serde_json::json!([]);
        value
    };
    let error = classify(&rules(without_helper), &ledger, &libraries, Some(&alone()))
        .err()
        .expect("stale rule");
    assert!(error.contains("other-only"), "{error}");
    // Before the other build is measured nothing is stale.
    classify(&rules(rules_value), &ledger, &libraries, None).expect("not judged");
}

/// A function exported for the crypto backends from an internal header is
/// classified like a public one.
#[test]
fn ownership_covers_internal_backend_exports() {
    let mut ledger = ledger();
    ledger.push(entry(
        "internal-export",
        "xmlSecKeyDataKEMGetRecipientKey",
        "XMLSEC_EXPORT xmlSecKeyPtr xmlSecKeyDataKEMGetRecipientKey (xmlSecKeyDataPtr data);",
    ));
    let declared: BTreeMap<&str, &str> = ledger
        .iter()
        .filter(|item| matches!(item.kind.as_str(), "export-function" | "internal-export"))
        .map(|item| (item.name.as_str(), item.kind.as_str()))
        .collect();
    let exports = declared
        .keys()
        .map(|name| export(name, Kind::Function))
        .collect();
    let libraries = vec![library("libxmlsec1", exports, &declared).expect("library")];
    let functions =
        classify(&rules(base_rules()), &ledger, &libraries, Some(&alone())).expect("classify");
    let json = serde_json::to_value(&functions).expect("serialize");
    assert!(
        json.as_array()
            .expect("array")
            .contains(&serde_json::json!({
                "name": "xmlSecKeyDataKEMGetRecipientKey",
                "returns": {"kind": "borrowed", "owner": "data"}
            })),
        "{json}"
    );
}

/// Rules resolve placeholders: the destroy function from the returned type,
/// the owner from the first parameter, the adopted argument by position.
#[test]
fn ownership_rules_resolve_per_function() {
    let ledger = ledger();
    let functions = classify(
        &rules(base_rules()),
        &ledger,
        &exported(&ledger),
        Some(&alone()),
    )
    .expect("classify");
    let json = serde_json::to_value(&functions).expect("serialize");
    assert_eq!(
        json,
        serde_json::json!([
            {"name": "xmlSecKeyAdoptName", "returns": {"kind": "value"}, "adopts": ["name"]},
            {"name": "xmlSecKeyCreate", "returns": {"kind": "owned", "release": "xmlSecKeyDestroy"}},
            {"name": "xmlSecKeyDestroy", "returns": {"kind": "value"}},
            {"name": "xmlSecKeyGetName", "returns": {"kind": "borrowed", "owner": "key"}},
            {"name": "xmlSecKeyWrite", "returns": {"kind": "value"}, "outputs": {"buf": {"kind": "owned", "release": "xmlFree"}, "names": {"kind": "input"}}}
        ])
    );
}

/// Every pointer to a writable pointer needs a rule, including one to const
/// characters; an input-only array is classified explicitly, never assumed.
#[test]
fn ownership_requires_a_rule_for_every_output_parameter() {
    let ledger = ledger();
    let mut json = base_rules();
    json["outputs"] = serde_json::json!([]);
    let error = classify(&rules(json), &ledger, &exported(&ledger), Some(&alone()))
        .err()
        .expect("unclassified output");
    assert!(error.contains("xmlSecKeyWrite (output buf)"), "{error}");
    assert!(error.contains("xmlSecKeyWrite (output names)"), "{error}");

    let mut input_return = base_rules();
    input_return["returns"][1]["returns"] = serde_json::json!({"kind": "input"});
    let error = classify(
        &rules(input_return),
        &ledger,
        &exported(&ledger),
        Some(&alone()),
    )
    .err()
    .expect("input return");
    assert!(
        error.contains("return rule getter classifies a returned pointer as input"),
        "{error}"
    );
}

/// A pointer-returning function no rule covers fails generation by name.
#[test]
fn ownership_requires_a_rule_for_every_returned_pointer() {
    let ledger = ledger();
    let mut json = base_rules();
    json["returns"].as_array_mut().expect("array").remove(1);
    let error = classify(&rules(json), &ledger, &exported(&ledger), Some(&alone()))
        .err()
        .expect("unclassified");
    assert!(error.contains("xmlSecKeyGetName"), "{error}");
}

/// A rule that matches nothing, a release that is not exported and a rule
/// without a rationale are each refused.
#[test]
fn ownership_rules_must_be_live_and_resolvable() {
    let ledger = ledger();
    let mut stale = base_rules();
    stale["adopts"][0]["name_regex"] = "NoSuchFunction".into();
    let error = classify(&rules(stale), &ledger, &exported(&ledger), Some(&alone()))
        .err()
        .expect("stale");
    assert!(error.contains("match nothing: adopt"), "{error}");

    let mut release = base_rules();
    release["returns"][0]["returns"]["release"] = "xmlSecKeyFree".into();
    let error = classify(&rules(release), &ledger, &exported(&ledger), Some(&alone()))
        .err()
        .expect("release");
    assert!(
        error.contains("released by xmlSecKeyFree, which is not exported"),
        "{error}"
    );

    let mut silent = base_rules();
    silent["returns"][1]["rationale"] = " ".into();
    let error = classify(&rules(silent), &ledger, &exported(&ledger), Some(&alone()))
        .err()
        .expect("rationale");
    assert!(error.contains("getter gives no rationale"), "{error}");
}

/// A function the libraries do not export is outside the baseline even if
/// the ledger declares it.
#[test]
fn ownership_covers_only_exported_functions() {
    let ledger = ledger();
    let mut libraries = exported(&ledger);
    libraries[0] = library(
        "libxmlsec1",
        vec![export("xmlSecKeyDestroy", Kind::Function)],
        &BTreeMap::from([("xmlSecKeyDestroy", "export-function")]),
    )
    .expect("library");
    let mut json = base_rules();
    json["returns"] = serde_json::json!([]);
    json["outputs"] = serde_json::json!([]);
    json["adopts"] = serde_json::json!([]);
    let functions = classify(&rules(json), &ledger, &libraries, Some(&alone())).expect("classify");
    let json = serde_json::to_value(&functions).expect("serialize");
    assert_eq!(
        json,
        serde_json::json!([{"name": "xmlSecKeyDestroy", "returns": {"kind": "value"}}])
    );
}
