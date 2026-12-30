use super::*;

#[test]
fn sanitized_code_keeps_every_line_of_a_continued_literal() {
    // Export detection indexes the sanitized text by physical line, so a
    // string literal continued with a backslash-newline keeps its newline
    // and the export after it stays on its own line.
    let header = "#define XMLSEC_TEXT \"first\\\nsecond\"\nXMLSEC_EXPORT int xmlSecAfter(void);\n";
    let code = sanitize_c(header);
    let lines: Vec<_> = code.lines().collect();
    assert_eq!(lines.len(), header.lines().count());
    assert!(lines[2].contains("XMLSEC_EXPORT"), "{lines:?}");
    assert!(!lines[1].contains("XMLSEC_EXPORT"), "{lines:?}");
}

#[test]
fn a_line_comment_continued_with_a_backslash_hides_the_next_line() {
    // Line splicing comes before comment removal (C11 5.1.1.2, phases 2 and
    // 3), so a `//` comment ending in a backslash also covers the next
    // line: the declaration there is comment text, while the line count
    // stays that of the input.
    let header = "// Hidden declaration \\\nXMLSEC_EXPORT int xmlSecHidden(void);\nXMLSEC_EXPORT int xmlSecReal(void);\n";
    let code = sanitize_c(header);
    let lines: Vec<_> = code.lines().collect();
    assert_eq!(lines.len(), header.lines().count());
    assert!(!lines[1].contains("xmlSecHidden"), "{lines:?}");
    assert!(lines[2].contains("xmlSecReal"), "{lines:?}");
}

fn evidence() -> BTreeMap<String, Evidence> {
    BTreeMap::from([(
        "test".into(),
        Evidence {
            test: "capability_ledger::test".into(),
            description: "classification evidence".into(),
        },
    )])
}

fn rule(id: &str, kinds: &[&str], name_regex: Option<&str>) -> Rule {
    Rule {
        id: id.into(),
        kinds: kinds.iter().map(|kind| (*kind).into()).collect(),
        name_regex: name_regex.map(str::to_owned),
        source_regex: None,
        followed: None,
        outcome: Outcome::Planned,
        rationale: "not implemented".into(),
        evidence: "test".into(),
    }
}

fn upstream() -> Upstream {
    Upstream::libxmlsec1(Versions {
        release: "1.3.13".into(),
        master: "1.3.14".into(),
    })
}

#[test]
fn an_item_declared_alike_by_both_builds_is_recorded_once() {
    // A declaration both builds have is one item without a build; one the
    // master changed is two items, each naming the build that declares it.
    let merged = merge_surface(
        vec![
            item("macro", "Same", "a.h", 1, "same"),
            item("macro", "Changed", "a.h", 2, "old"),
            item("macro", "Removed", "a.h", 3, "gone"),
        ],
        vec![
            item("macro", "Same", "a.h", 7, "same"),
            item("macro", "Changed", "a.h", 8, "new"),
            item("macro", "Added", "a.h", 9, "added"),
        ],
    );
    let found: Vec<(&str, &str, Option<Build>)> = merged
        .iter()
        .map(|entry| (entry.name.as_str(), entry.detail.as_str(), entry.only_in))
        .collect();
    assert_eq!(
        found,
        vec![
            ("Added", "added", Some(Build::Master)),
            ("Changed", "new", Some(Build::Master)),
            ("Changed", "old", Some(Build::Release)),
            ("Removed", "gone", Some(Build::Release)),
            ("Same", "same", None),
        ]
    );
}

fn divergence(id: &str, only_in: Build, followed: bool) -> DivergenceRule {
    DivergenceRule {
        id: id.into(),
        only_in,
        kinds: vec!["macro".into()],
        name_regex: None,
        detail_regex: None,
        source_regex: None,
        followed,
        rationale: "reviewed".into(),
    }
}

/// A divergence reviewed for a string's value covers that value only: a new
/// value of the same string needs a new review.
#[test]
fn a_divergence_with_reviewed_values_covers_no_other_value() {
    let mut reviewed = item("macro", "xmlSecNodeDHSeed", "s.c", 1, "seed");
    reviewed.only_in = Some(Build::Master);
    let mut changed = item("macro", "xmlSecNodeDHSeed", "s.c", 1, "SEED");
    changed.only_in = Some(Build::Master);
    let rules = |surface| {
        classify(
            surface,
            RulesFile {
                schema_version: 1,
                evidence: evidence(),
                divergences: vec![DivergenceRule {
                    name_regex: Some("^xmlSecNodeDHSeed$".into()),
                    detail_regex: Some("^seed$".into()),
                    ..divergence("master-values", Build::Master, true)
                }],
                rules: vec![rule("macros", &["macro"], None)],
            },
            upstream(),
        )
    };
    assert!(rules(vec![reviewed]).is_ok());
    let error = rules(vec![changed]).expect_err("an unreviewed value");
    assert!(error.contains("matched no divergence rule"), "{error}");
}

/// One divergence id names one decision.
#[test]
fn duplicate_divergence_ids_are_refused() {
    let mut master_only = item("macro", "Added", "a.h", 1, "added");
    master_only.only_in = Some(Build::Master);
    let error = classify(
        vec![master_only],
        RulesFile {
            schema_version: 1,
            evidence: evidence(),
            divergences: vec![
                divergence("same", Build::Master, true),
                divergence("same", Build::Master, false),
            ],
            rules: vec![rule("macros", &["macro"], None)],
        },
        upstream(),
    )
    .expect_err("duplicate ids");
    assert!(error.contains("duplicate divergence id same"), "{error}");
}

#[test]
fn an_item_of_one_build_needs_a_divergence_naming_that_build() {
    // Every item is classified by the ordinary rules whatever its build; an
    // item one build declares differently must also be covered by a reviewed
    // divergence for that build, which says whether the library offers it.
    let mut master_only = item("macro", "Added", "a.h", 1, "added");
    master_only.only_in = Some(Build::Master);
    let shared = item("macro", "Same", "a.h", 2, "same");
    let rules = |divergences: Vec<DivergenceRule>| RulesFile {
        schema_version: 1,
        evidence: evidence(),
        rules: vec![rule("macros", &["macro"], None)],
        divergences,
    };
    // No divergence, or one for the other build, leaves the item uncovered.
    for divergences in [
        Vec::new(),
        vec![divergence("release-macros", Build::Release, false)],
    ] {
        let error = classify(
            vec![master_only.clone(), shared.clone()],
            rules(divergences),
            upstream(),
        )
        .expect_err("a master item needs a master divergence");
        assert!(error.contains("no divergence rule"), "{error}");
        assert!(error.contains("Added"), "{error}");
        assert!(!error.contains("Same"), "{error}");
    }
    let ledger = classify(
        vec![master_only, shared],
        rules(vec![divergence("master-macros", Build::Master, true)]),
        upstream(),
    )
    .expect("both items are classified");
    assert_eq!(ledger.items[0].classification, "macros");
    assert_eq!(ledger.items[0].only_in, Some(Build::Master));
    assert_eq!(ledger.items[0].divergence.as_deref(), Some("master-macros"));
    assert_eq!(ledger.items[1].divergence, None);
    assert!(ledger.divergences["master-macros"].followed);
}

#[test]
fn a_rule_can_select_the_forms_the_library_does_not_follow() {
    // A rule with `followed: false` takes only items of one build whose
    // divergence the library does not follow; items of both builds and items
    // of a followed divergence fall through to the next rule.
    let mut unfollowed = item("macro", "Old", "a.h", 1, "old");
    unfollowed.only_in = Some(Build::Release);
    let mut followed = item("macro", "Kept", "a.h", 2, "kept");
    followed.only_in = Some(Build::Master);
    let shared = item("macro", "Same", "a.h", 3, "same");
    let ledger = classify(
        vec![unfollowed, followed, shared],
        RulesFile {
            schema_version: 1,
            evidence: evidence(),
            divergences: vec![
                divergence("release-macros", Build::Release, false),
                divergence("master-macros", Build::Master, true),
            ],
            rules: vec![
                Rule {
                    followed: Some(false),
                    ..rule("unfollowed", &["macro"], None)
                },
                rule("macros", &["macro"], None),
            ],
        },
        upstream(),
    )
    .expect("every item is classified");
    let classes: Vec<_> = ledger
        .items
        .iter()
        .map(|entry| (entry.name.as_str(), entry.classification.as_str()))
        .collect();
    assert_eq!(
        classes,
        [
            ("Old", "unfollowed"),
            ("Kept", "macros"),
            ("Same", "macros")
        ]
    );
}

#[test]
fn a_divergence_that_covers_nothing_is_refused() {
    // A reviewed divergence upstream resolved must be removed, not kept.
    let error = classify(
        vec![item("macro", "Same", "a.h", 1, "same")],
        RulesFile {
            schema_version: 1,
            evidence: evidence(),
            divergences: vec![divergence("stale", Build::Master, true)],
            rules: vec![rule("macros", &["macro"], None)],
        },
        upstream(),
    )
    .expect_err("an unused divergence fails");
    assert!(error.contains("stale"), "{error}");
}

#[test]
fn every_unclassified_item_is_reported_at_once() {
    // A new upstream build is reviewed in one pass, not one item per run.
    let error = classify(
        vec![
            item("new-kind", "first", "a.h", 1, "a"),
            item("new-kind", "second", "a.h", 2, "b"),
        ],
        RulesFile {
            schema_version: 1,
            evidence: evidence(),
            divergences: Vec::new(),
            rules: vec![rule("headers", &["header"], None)],
        },
        upstream(),
    )
    .expect_err("unclassified items fail");
    assert!(error.starts_with("2 items"), "{error}");
    assert!(
        error.contains("first") && error.contains("second"),
        "{error}"
    );
}

#[test]
fn behavior_evidence_requires_an_exact_test_declaration() {
    // A renamed test whose new name extends the old one, or a comment that
    // retains the old spelling, must not keep stale ledger evidence alive.
    let source = "// fn expected\n#[test]\nfn expected_for_case() {}\n";
    assert!(
        !contains_test_declaration(source, "expected").expect("test declaration matching must run")
    );
}

#[test]
fn behavior_evidence_finds_tests_after_rust_comments() {
    // Rust comments are item trivia and may legally separate an attribute
    // from the function to which it applies.
    let source =
        "#[test]\n// rationale\n/* more\n * /* nested */ rationale\n */\nfn expected() {}\n";
    assert!(
        contains_test_declaration(source, "expected").expect("test declaration matching must run")
    );
}

#[test]
fn behavior_evidence_ignores_test_syntax_inside_raw_strings() {
    let source = "const FIXTURE: &str = r#\"\n#[test]\nfn expected() {}\n\"#;\n";
    assert!(
        !contains_test_declaration(source, "expected").expect("test declaration matching must run")
    );
}

#[test]
fn behavior_evidence_rejects_disabled_or_conditional_tests() {
    for source in [
        "#[test]\n#[ignore]\nfn expected() {}\n",
        "#[test]\n#[should_panic]\nfn expected() {}\n",
        "#[test]\n#[cfg(any())]\nfn expected() {}\n",
        "#[test]\n#[cfg_attr(all(), ignore)]\nfn expected() {}\n",
    ] {
        assert!(
            !contains_test_declaration(source, "expected")
                .expect("test declaration matching must run"),
            "disabled or conditional test must not certify evidence: {source}"
        );
    }
}

#[test]
fn behavior_evidence_rejects_conditionally_compiled_source_files() {
    for source in [
        "#![cfg(feature = \"optional\")]\n#[test]\nfn expected() {}\n",
        "#![cfg_attr(all(), cfg(any()))]\n#[test]\nfn expected() {}\n",
    ] {
        assert!(
            !contains_test_declaration(source, "expected")
                .expect("test declaration matching must run"),
            "conditional source file must not certify evidence: {source}"
        );
    }
}

#[test]
fn behavior_evidence_allows_an_unconditional_source_file() {
    let source = "#![allow(dead_code)]\n#[test]\nfn expected() {}\n";
    assert!(
        contains_test_declaration(source, "expected").expect("test declaration matching must run")
    );
}

#[test]
fn behavior_evidence_finds_unconditional_tests_in_nested_modules() {
    let source = "mod nested {\n    #[test]\n    fn expected() {}\n}\n";
    assert!(
        contains_test_declaration(source, "expected").expect("test declaration matching must run")
    );
}

#[test]
fn behavior_evidence_rejects_ambiguous_test_names() {
    // A stale assertion must not be kept alive by an unrelated test with
    // the same leaf name in a different module.
    let source = "mod first {\n    #[test]\n    fn expected() {}\n}\n\
                      mod second {\n    #[test]\n    fn expected() {}\n}\n";
    assert!(
        !contains_test_declaration(source, "expected").expect("test declaration matching must run")
    );
}

#[test]
fn behavior_evidence_rejects_tests_in_conditional_modules() {
    for module_attribute in [
        "#[cfg(feature = \"optional\")]",
        "#[cfg(any())]",
        "#[cfg_attr(all(), cfg(any()))]",
    ] {
        let source =
            format!("{module_attribute}\nmod nested {{\n    #[test]\n    fn expected() {{}}\n}}\n");
        assert!(
            !contains_test_declaration(&source, "expected")
                .expect("test declaration matching must run"),
            "conditional module must not certify evidence: {source}"
        );
    }
}

#[test]
fn behavior_evidence_allows_the_test_harness_module_condition() {
    let source = "#[cfg(test)]\nmod tests {\n    #[test]\n    fn expected() {}\n}\n";
    assert!(
        contains_test_declaration(source, "expected").expect("test declaration matching must run")
    );
}

#[test]
fn behavior_evidence_rejects_an_exact_duplicate_assertion() {
    let assertion = BehaviorTest {
        file: "tests/behavioral_compatibility.rs".into(),
        test: "c_boundary_behaviors_are_explicitly_planned".into(),
        description: "same assertion".into(),
    };
    let evidence = BTreeMap::from([(
        "duplicate".into(),
        BehaviorEvidence {
            positive: vec![assertion.clone()],
            negative: vec![assertion],
        },
    )]);

    let error = validate_behavior_evidence(&evidence)
        .expect_err("identical assertions must not represent both outcomes");
    assert!(error.contains("duplicate"), "{error}");
}

#[test]
fn behavior_evidence_rejects_duplicates_within_each_polarity() {
    let positive = BehaviorTest {
        file: "src/tests.rs".into(),
        test: "behavior_evidence_rejects_duplicates_within_each_polarity".into(),
        description: "positive assertion".into(),
    };
    let negative = BehaviorTest {
        file: "src/tests.rs".into(),
        test: "behavior_evidence_allows_paired_assertions_from_one_test".into(),
        description: "negative assertion".into(),
    };

    for (duplicate_positive, duplicate_negative) in [(true, false), (false, true)] {
        let evidence = BTreeMap::from([(
            "duplicate-polarity".into(),
            BehaviorEvidence {
                positive: if duplicate_positive {
                    vec![positive.clone(), positive.clone()]
                } else {
                    vec![positive.clone()]
                },
                negative: if duplicate_negative {
                    vec![negative.clone(), negative.clone()]
                } else {
                    vec![negative.clone()]
                },
            },
        )]);

        let error = validate_behavior_evidence(&evidence)
            .expect_err("one polarity must not repeat an identical assertion");
        assert!(error.contains("duplicate"), "{error}");
    }
}

#[test]
fn behavior_evidence_allows_paired_assertions_from_one_test() {
    let assertion = BehaviorTest {
        file: "src/tests.rs".into(),
        test: "behavior_evidence_allows_paired_assertions_from_one_test".into(),
        description: "acceptance outcome".into(),
    };
    let evidence = BTreeMap::from([(
        "differential".into(),
        BehaviorEvidence {
            positive: vec![assertion.clone()],
            negative: vec![BehaviorTest {
                description: "rejection outcome".into(),
                ..assertion
            }],
        },
    )]);

    validate_behavior_evidence(&evidence)
        .expect("one differential test may prove distinct paired assertions");
}

#[test]
fn behavior_evidence_rejects_unreferenced_entries() {
    let evidence = BTreeMap::from([(
        "orphan".into(),
        BehaviorEvidence {
            positive: Vec::new(),
            negative: Vec::new(),
        },
    )]);
    let referenced = BTreeSet::new();

    let error = validate_behavior_evidence_references(&evidence, &referenced)
        .expect_err("orphan evidence must not reach the generated ledger");
    assert!(error.contains("orphan"), "{error}");
}

#[test]
fn resolves_adjacent_literals_and_upstream_prefix_macros() {
    // Experimental 1.3.13 URIs concatenate a private namespace macro and suffix.
    let macros = BTreeMap::from([(
        "XMLSEC_EXPERIMENTAL".into(),
        "https://example.test/algorithms#".into(),
    )]);
    assert_eq!(
        resolve_c_string_expression(r#"XMLSEC_EXPERIMENTAL "ml-dsa" "-44""#, &macros)
            .expect("expression must resolve"),
        "https://example.test/algorithms#ml-dsa-44"
    );
}

#[test]
fn rejects_unresolved_uri_macros() {
    // Silent macro loss would omit the newest upstream algorithm families.
    let error = resolve_c_string_expression("XMLSEC_UNKNOWN \"suffix\"", &BTreeMap::new())
        .expect_err("unknown macro must fail");
    assert!(error.contains("XMLSEC_UNKNOWN"));
}

#[test]
fn rejects_unparsed_uri_expression_tokens() {
    // A partially parsed expression would publish a truncated URI as donor truth.
    let macros = BTreeMap::from([("XMLSEC_PREFIX".into(), "urn:test:".into())]);
    for expression in [
        "XMLSEC_PREFIX lowercase \"suffix\"",
        "XMLSEC_PREFIX \"suffix\" trailing",
    ] {
        let error = resolve_c_string_expression(expression, &macros)
            .expect_err("every expression byte must be recognized");
        assert!(error.contains("unparsed"), "{error}");
    }
}

#[test]
fn installed_header_assignment_stops_without_a_continuation() {
    // A later distribution entry must not become a public header accidentally.
    let content = "inc_HEADERS = public.h\nEXTRA_DIST = private.h\n";
    let mut headers = BTreeSet::new();
    collect_installed_headers(content, Path::new("backend"), &mut headers);
    assert_eq!(
        headers,
        BTreeSet::from(["include/xmlsec/backend/public.h".into()])
    );
}

#[test]
fn cli_exit_statuses_are_derived_from_donor_control_flow() {
    // Evidence lines must follow the donor statements instead of generator constants.
    // An unknown command leaves `res` at 1; a helper's own "success" comment
    // is not main's.
    let content = r#"static int helper(void) {
    /* success! */
    res = 0;
}
int main(void) {
    int res = 1;
    if(command == xmlSecAppCommandUnknown) {
        fprintf(stderr, "Error: unknown command \"%s\"\n", utf8_argv[1]);
        xmlSecAppPrintUsage();
        goto done;
    }
    ret = xmlSecAppExecute(command, utf8_argv + pos, argc - pos);
    if(ret < 0) {
        goto done;
    }

    /* success! */
    res = 0;
done:
    return(res);
}"#;
    let entries = extract_cli_exit_statuses(content).expect("fixture must be recognized");
    assert_eq!(
        entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.line, entry.exit_code))
            .collect::<Vec<_>>(),
        vec![
            ("success", 18, Some(0)),
            ("unknown-command", 10, Some(1)),
            ("failure", 6, Some(1)),
        ]
    );

    let error = extract_cli_exit_statuses(&content.replace(
        "    /* success! */\n    res = 0;\ndone:",
        "    /* done */\n    res = 0;\ndone:",
    ))
    .expect_err("missing semantic marker must fail closed");
    assert!(error.contains("success"), "{error}");
}

#[test]
fn required_test_runners_fail_closed() {
    // A renamed donor runner must disappear only through an explicit baseline update.
    let directory = env::temp_dir().join(format!(
        "xml-sec-ledger-runner-drift-{}",
        std::process::id()
    ));
    if directory.exists() {
        fs::remove_dir_all(&directory).expect("stale runner fixture must be removable");
    }
    fs::create_dir_all(&directory).expect("runner fixture must be creatable");
    for script in ["testDSig.sh", "testEnc.sh"] {
        fs::write(directory.join(script), "#!/bin/sh\n").expect("runner fixture must be writable");
    }
    let error =
        required_test_runner_items(&directory).expect_err("a missing required runner must fail");
    assert!(error.contains("testKeys.sh"), "{error}");
    fs::remove_dir_all(directory).expect("runner fixture must be removable");
}

/// `strings.c` gives an algorithm URI and every other exported string,
/// a wire name or namespace whose value the ledger records, so that a value
/// one build changes is an item of each build. A wire string may be empty;
/// a URI may not.
#[test]
fn strings_are_uris_or_wire_strings_with_their_values() {
    let fixture = tempfile::tempdir().expect("strings fixture must be creatable");
    let donor = fixture.path();
    fs::create_dir_all(donor.join("src")).expect("strings fixture must be creatable");
    fs::write(
        donor.join("src/strings.c"),
        "#define NS \"urn:ns#\"\n\
         const xmlChar xmlSecHrefThing[] = NS \"thing\";\n\
         const xmlChar xmlSecNodeDHSeed[]  = \"seed\";\n\
         const xmlChar xmlSecStringEmpty[] = \"\";\n",
    )
    .expect("strings fixture must be writable");
    let mut items = Vec::new();
    extract_algorithm_uris(donor, &mut items).expect("strings are extracted");
    let found: Vec<(&str, &str, &str)> = items
        .iter()
        .map(|item| (item.kind.as_str(), item.name.as_str(), item.detail.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("algorithm-uri", "xmlSecHrefThing", "urn:ns#thing"),
            ("wire-string", "xmlSecNodeDHSeed", "seed"),
            ("wire-string", "xmlSecStringEmpty", ""),
        ]
    );
    fs::write(
        donor.join("src/strings.c"),
        "const xmlChar xmlSecHrefNothing[] = \"\";\n",
    )
    .expect("strings fixture must be writable");
    let error = extract_algorithm_uris(donor, &mut Vec::new()).expect_err("an empty URI fails");
    assert!(error.contains("xmlSecHrefNothing"), "{error}");
}

/// A value is recorded as exported: escapes decoded whatever their spelling,
/// a semicolon or an escaped quote inside a literal kept, not taken for the
/// end of the initializer.
#[test]
fn wire_values_are_decoded_and_literals_keep_their_punctuation() {
    let fixture = tempfile::tempdir().expect("strings fixture must be creatable");
    let donor = fixture.path();
    fs::create_dir_all(donor.join("src")).expect("strings fixture must be creatable");
    fs::write(
        donor.join("src/strings.c"),
        "const xmlChar xmlSecStringLF[] = \"\\n\";\n\
         const xmlChar xmlSecStringHexLF[] = \"\\x0a\";\n\
         const xmlChar xmlSecNodeExample[] = \"a;b\";\n\
         const xmlChar xmlSecNodeQuoted[] = \"say \\\"hi\\\"\";\n",
    )
    .expect("strings fixture must be writable");
    let mut items = Vec::new();
    extract_algorithm_uris(donor, &mut items).expect("strings are extracted");
    let found: Vec<(&str, &str)> = items
        .iter()
        .map(|item| (item.name.as_str(), item.detail.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("xmlSecStringLF", "\n"),
            ("xmlSecStringHexLF", "\n"),
            ("xmlSecNodeExample", "a;b"),
            ("xmlSecNodeQuoted", "say \"hi\""),
        ]
    );
}

#[test]
fn first_matching_rule_wins() {
    // Ordered rules allow a precise supported subset before a planned fallback.
    let ledger = classify(
        vec![
            item(
                "algorithm-uri",
                "supported",
                "strings.c",
                1,
                "urn:supported",
            ),
            item("algorithm-uri", "future", "strings.c", 2, "urn:future"),
        ],
        RulesFile {
            schema_version: 1,
            evidence: evidence(),
            divergences: Vec::new(),
            rules: vec![
                rule("supported", &["algorithm-uri"], Some("^supported$")),
                rule("fallback", &["algorithm-uri"], None),
            ],
        },
        upstream(),
    )
    .expect("both ordered rules must classify at least one item");
    assert_eq!(ledger.items[0].classification, "supported");
    assert_eq!(ledger.items[1].classification, "fallback");
    assert_eq!(ledger.classifications.len(), 2);
}

#[test]
fn rejects_items_without_a_classification() {
    // New upstream categories cannot disappear from the generated baseline.
    let error = classify(
        vec![item("new-kind", "new-item", "new.h", 1, "new")],
        RulesFile {
            schema_version: 1,
            evidence: evidence(),
            divergences: Vec::new(),
            rules: vec![rule("headers", &["header"], None)],
        },
        upstream(),
    )
    .expect_err("unclassified item must fail");
    assert!(error.contains("matched no classification rule"));
}

#[test]
fn rejects_rules_that_no_longer_match_upstream() {
    // Stale allowlist entries must be reviewed instead of silently surviving upgrades.
    let error = classify(
        vec![item("header", "current.h", "current.h", 1, "header")],
        RulesFile {
            schema_version: 1,
            evidence: evidence(),
            divergences: Vec::new(),
            rules: vec![
                rule("current", &["header"], None),
                rule("removed", &["algorithm-uri"], None),
            ],
        },
        upstream(),
    )
    .expect_err("unused rule must fail");
    assert!(error.contains("removed"));
}

#[test]
fn export_parser_ignores_return_type_and_calling_convention() {
    // Exported symbol identity comes from the declarator, not macro-like prefixes.
    assert_eq!(
        exported_name("XMLSEC_EXPORT int XMLSEC_CALL xmlSecInit(void);").as_deref(),
        Some("xmlSecInit")
    );
    assert_eq!(
        exported_name("XMLSEC_EXPORT_VAR const xmlChar xmlSecNameId[];").as_deref(),
        Some("xmlSecNameId")
    );
}

#[test]
fn export_parser_selects_the_outer_function_declarator() {
    // Nested callback types and trailing annotations are not exported symbols.
    assert_eq!(
        exported_name("XMLSEC_EXPORT int XMLSEC_CALL xmlSecRegister(int (*callback)(void *ctx));")
            .as_deref(),
        Some("xmlSecRegister")
    );
    assert_eq!(
        exported_name("XMLSEC_EXPORT int XMLSEC_CALL xmlSecInit(void) XMLSEC_API(1);").as_deref(),
        Some("xmlSecInit")
    );
    assert_eq!(
        exported_name("XMLSEC_DEPRECATED(1) XMLSEC_EXPORT int XMLSEC_CALL xmlSecInit(void);")
            .as_deref(),
        Some("xmlSecInit")
    );
}

#[test]
fn declaration_collector_ignores_semicolons_in_comments_and_literals() {
    // Documentation entities and examples must not truncate a public declaration.
    let lines = [
        "typedef enum {",
        "    value = 0, /* compares as value &lt; limit; */",
        "    other = 1 /* example: \"done;\" */",
        "} xmlSecExample;",
    ];
    let (declaration, end) = collect_declaration(&lines, 0).expect("enum must parse");
    assert_eq!(end, 3);
    assert!(declaration.contains("xmlSecExample;"));
}

#[test]
fn macro_collector_preserves_the_complete_definition() {
    // A continuation-body change must produce a generated ledger diff.
    let lines = [
        "#define xmlSecAssert(condition) \\",
        "    do { \\",
        "        check(condition); \\",
        "    } while(0)",
        "#define xmlSecNext 1",
    ];
    let (definition, end) = collect_macro_definition(&lines, 0);
    assert_eq!(end, 3);
    assert!(definition.contains("check(condition)"));
    assert!(!definition.contains("xmlSecNext"));
}

#[test]
fn typedef_parser_extracts_public_alias_declarators() {
    // Scalar, pointer, and inline-layout aliases are separate public C names.
    assert_eq!(
        typedef_aliases("typedef size_t xmlSecSize;"),
        vec!["xmlSecSize"]
    );
    assert_eq!(
        typedef_aliases("typedef struct _xmlSecKey xmlSecKey, *xmlSecKeyPtr;"),
        vec!["xmlSecKey", "xmlSecKeyPtr"]
    );
    assert_eq!(
        typedef_aliases("typedef struct { int member; } xmlSecInline, *xmlSecInlinePtr;"),
        vec!["xmlSecInline", "xmlSecInlinePtr"]
    );
}

#[test]
fn build_define_parser_only_accepts_compiler_definitions() {
    // Configure shell variables are not part of the public preprocessor surface,
    // while every XMLSEC_* compiler token is part of the donor build contract.
    let content = r#"XMLSEC_CRYPTO_CFLAGS=\"-I/example\"
XMLSEC_CRYPTO_DISABLED_LIST=\"openssl\"
CFLAGS=\"$CFLAGS -DXMLSEC_NO_DES -DXMLSEC_CRYPTO_OPENSSL=1\"
XMLSEC_DEFINES=\"$XMLSEC_DEFINES -DXMLSEC_STATIC=1 -DXMLSEC_DL_LIBLTDL=1\"
OPENSSL_CFLAGS=\"$OPENSSL_CFLAGS -DXMLSEC_OPENSSL3_ENGINES=1\"
MSCRYPTO_CFLAGS=\"$MSCRYPTO_CFLAGS -DXMLSEC_CUSTOM_CRYPT32=1\""#;
    let entries = extract_build_defines_from_content(content);
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        vec![
            "XMLSEC_NO_DES",
            "XMLSEC_CRYPTO_OPENSSL",
            "XMLSEC_STATIC",
            "XMLSEC_DL_LIBLTDL",
            "XMLSEC_OPENSSL3_ENGINES",
            "XMLSEC_CUSTOM_CRYPT32",
        ]
    );
}

#[test]
fn normalization_preserves_c_literal_bytes() {
    // Whitespace trivia may collapse, but bytes inside C literals are semantic.
    assert_eq!(
        normalize_c("#define VALUE   \" \"\n  \"  \"").unwrap(),
        "#define VALUE \" \" \"  \""
    );
    assert_ne!(
        normalize_c("#define VALUE \" \"").unwrap(),
        normalize_c("#define VALUE \"  \"").unwrap()
    );
}

#[test]
fn c_normalization_removes_comments_but_preserves_literal_markers() {
    // Donor comments are trivia, while identical bytes inside literals are public data.
    assert_eq!(
        normalize_c(
            "int value /* owner's note */ = call(\"/*kept*/\", '//'); // tail \\\ndiscarded\n;"
        )
        .unwrap(),
        "int value = call(\"/*kept*/\", '//'); ;"
    );
}

/// A definition split over lines and the space some declarations put before
/// their parameter list are layout: neither makes a form of its own.
#[test]
fn normalization_ignores_line_splices_and_the_space_before_parameters() {
    assert_eq!(
        normalize_c("#define xmlSecThingId \\\n        xmlSecThingGetKlass()").unwrap(),
        "#define xmlSecThingId xmlSecThingGetKlass()"
    );
    // The splice itself is no white space: it may stand inside a token.
    assert_eq!(
        normalize_c("#define xmlSecThing fo\\\no").unwrap(),
        "#define xmlSecThing foo"
    );
    assert_eq!(
        normalize_c("#define xmlSecThing a\\\n b").unwrap(),
        "#define xmlSecThing a b"
    );
    let detail = |declaration: &str| {
        let mut items = Vec::new();
        extract_export(
            declaration,
            "include/xmlsec/a.h",
            "include/xmlsec/a.h",
            1,
            &mut items,
        )
        .expect("an export is extracted");
        items.remove(0).detail
    };
    assert_eq!(
        detail("XMLSEC_EXPORT int   xmlSecThingRun   (int (*call)(void));"),
        "XMLSEC_EXPORT int xmlSecThingRun(int (*call)(void));"
    );
    assert_eq!(
        detail("XMLSEC_EXPORT int xmlSecThingRun(int (*call)(void));"),
        "XMLSEC_EXPORT int xmlSecThingRun(int (*call)(void));"
    );
}

/// A build that defines the string constants as macros records the values a
/// build exporting them as variables does, as the same items and as no macro.
#[test]
fn string_constants_are_the_same_items_as_variables_and_as_macros() {
    let fixture = tempfile::tempdir().expect("strings fixture must be creatable");
    let write = |build: &str, path: &str, text: &str| {
        let path = fixture.path().join(build).join(path);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create a directory");
        fs::write(path, text).expect("write a donor file");
    };
    write(
        "variables",
        "src/strings.c",
        "const xmlChar xmlSecHrefThing[] = \"urn:ns#thing\";\nconst xmlChar xmlSecStringEmpty[] = \"\";\n",
    );
    let header = "#define xmlSecHrefThing ((const xmlChar *)\"urn:ns#thing\")\n\
                  #define xmlSecStringEmpty ((const xmlChar *)\"\")\n\
                  #define xmlSecHrefOldThing xmlSecHrefThing\n";
    write("macros", STRINGS_HEADER, header);
    let strings = |build: &str| {
        let mut items = Vec::new();
        extract_algorithm_uris(&fixture.path().join(build), &mut items)
            .expect("strings are extracted");
        items
            .into_iter()
            .map(|item| (item.kind, item.name, item.source, item.detail))
            .collect::<Vec<_>>()
    };
    assert_eq!(strings("variables").len(), 2);
    assert_eq!(strings("variables"), strings("macros"));

    let mut declared = Vec::new();
    extract_header(
        &fixture.path().join("macros"),
        STRINGS_HEADER,
        &mut declared,
    )
    .expect("the header is extracted");
    let names: Vec<&str> = declared.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, ["xmlSecHrefOldThing"]);
}

/// What a header private to libxmlsec1's own libraries declares is an
/// internal export, like that of a header it does not install.
#[test]
fn private_headers_declare_internal_exports() {
    let donor = tempfile::tempdir().expect("donor fixture must be creatable");
    for (path, text) in [
        ("src/own.h", "XMLSEC_EXPORT int xmlSecOwn(void);\n"),
        (
            "include/xmlsec/private/list.h",
            "struct _xmlSecPtrList { int size; };\nXMLSEC_EXPORT int xmlSecPtrListGet(void);\n",
        ),
        (
            "include/xmlsec/openssl/private/evp.h",
            "XMLSEC_CRYPTO_EXPORT int xmlSecOpenSSLKeyGetEvp(void);\n",
        ),
        // An installed header is a consumer's, not an internal one.
        (
            "include/xmlsec/openssl/app.h",
            "XMLSEC_CRYPTO_EXPORT int xmlSecOpenSSLAppInit(void);\n",
        ),
    ] {
        let path = donor.path().join(path);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create a directory");
        fs::write(path, text).expect("write a donor file");
    }
    let mut items = Vec::new();
    extract_internal_exports(donor.path(), &mut items).expect("exports are extracted");
    let found: Vec<(&str, &str, &str)> = items
        .iter()
        .map(|item| (item.kind.as_str(), item.name.as_str(), item.source.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            (
                "internal-export",
                "xmlSecOpenSSLKeyGetEvp",
                "include/xmlsec/openssl/private/evp.h"
            ),
            (
                "internal-export",
                "xmlSecPtrListGet",
                "include/xmlsec/private/list.h"
            ),
            ("internal-export", "xmlSecOwn", "src/own.h"),
        ]
    );
}

#[test]
fn c_normalization_rejects_unterminated_lexical_states() {
    // Truncated donor input must fail generation rather than enter the baseline.
    for malformed in ["int x; /*", "const char *x = \"unterminated", "int x = '"] {
        assert!(normalize_c(malformed).is_err(), "{malformed:?}");
    }
}

#[test]
fn preprocessor_conditions_preserve_nested_branch_history() {
    // Availability evidence includes both the selected branch and alternatives passed over.
    let conditions = preprocessor_conditions(
            "#ifdef XMLSEC_FEATURE\n#if XMLSEC_BACKEND\nint first;\n#elif XMLSEC_FALLBACK\nint second;\n#else\nint third;\n#endif\n#endif\n",
        )
        .expect("balanced conditions must parse");
    assert_eq!(
        conditions[2],
        ["#ifdef XMLSEC_FEATURE", "#if XMLSEC_BACKEND"]
    );
    assert_eq!(
        conditions[4],
        [
            "#ifdef XMLSEC_FEATURE",
            "#if XMLSEC_BACKEND",
            "#elif XMLSEC_FALLBACK",
        ]
    );
    assert_eq!(
        conditions[6],
        [
            "#ifdef XMLSEC_FEATURE",
            "#if XMLSEC_BACKEND",
            "#elif XMLSEC_FALLBACK",
            "#else",
        ]
    );
}

#[test]
fn preprocessor_conditions_reject_malformed_branching() {
    // A damaged donor guard stack must fail generation instead of losing availability data.
    for malformed in ["#else\n", "#if A\n#else\n#elif B\n#endif\n", "#if A\n"] {
        assert!(preprocessor_conditions(malformed).is_err(), "{malformed:?}");
    }
}

fn serialized_ledger(surface: Vec<SurfaceItem>) -> String {
    let ledger = classify(
        surface,
        RulesFile {
            schema_version: 1,
            evidence: evidence(),
            divergences: Vec::new(),
            rules: vec![rule("macros", &["macro"], None)],
        },
        upstream(),
    )
    .expect("every macro is classified");
    serde_json::to_string_pretty(&ledger).expect("the ledger serializes")
}

fn guarded(name: &str, line: usize, conditions: &[&str]) -> SurfaceItem {
    let mut entry = item("macro", name, "public.h", line, name);
    entry.conditions = conditions
        .iter()
        .map(|condition| (*condition).into())
        .collect();
    entry
}

#[test]
fn an_upstream_edit_that_only_moves_declarations_leaves_the_ledger_unchanged() {
    // Upstream master moves on with every commit. A comment added above a
    // declaration changes no surface fact, so it must not make the
    // committed ledger stale.
    let before = serialized_ledger(vec![
        guarded("A", 10, &["#ifndef XMLSEC_NO_A"]),
        guarded("B", 20, &[]),
    ]);
    let after = serialized_ledger(vec![
        guarded("A", 20, &["#ifndef XMLSEC_NO_A"]),
        guarded("B", 35, &[]),
    ]);
    assert_eq!(before, after);
}

#[test]
fn each_item_carries_its_own_preprocessor_conditions() {
    // Availability belongs to the declaration: a changed guard is a ledger
    // diff on exactly the items it guards, and an unguarded item stays bare.
    let ledger = classify(
        vec![
            guarded("A", 10, &["#ifndef XMLSEC_NO_A"]),
            guarded("B", 20, &[]),
        ],
        RulesFile {
            schema_version: 1,
            evidence: evidence(),
            divergences: Vec::new(),
            rules: vec![rule("macros", &["macro"], None)],
        },
        upstream(),
    )
    .expect("every macro is classified");
    assert_eq!(ledger.items[0].conditions, ["#ifndef XMLSEC_NO_A"]);
    assert_eq!(ledger.items[1].conditions, Vec::<String>::new());
    let changed = serialized_ledger(vec![
        guarded("A", 10, &["#ifndef XMLSEC_NO_A", "#if XMLSEC_EXTRA"]),
        guarded("B", 20, &[]),
    ]);
    assert_ne!(
        changed,
        serialized_ledger(vec![
            guarded("A", 10, &["#ifndef XMLSEC_NO_A"]),
            guarded("B", 20, &[]),
        ])
    );
}

#[test]
fn definitions_in_separate_branches_stay_separate_entries() {
    // The same name defined under #if and #else is two facts: their
    // conditions, not their positions, tell them apart.
    let surface = deduplicate_surface(vec![
        guarded("A", 10, &["#if XMLSEC_ONE"]),
        guarded("A", 12, &["#if XMLSEC_ONE", "#else"]),
        guarded("A", 30, &["#if XMLSEC_ONE"]),
    ]);
    assert_eq!(surface.len(), 2);
}

#[test]
fn an_anonymous_enum_is_named_by_its_first_enumerator() {
    // A position-derived name would change with every edit above the enum.
    let mut items = Vec::new();
    extract_enum(
        "typedef enum { /* first */ xmlSecFirst = 0, xmlSecSecond } ;",
        "public.h",
        40,
        &mut items,
    )
    .expect("the enum is recognized");
    assert_eq!(items[0].name, "anonymous-enum-xmlSecFirst");
    assert!(extract_enum("typedef enum { } ;", "public.h", 40, &mut items).is_err());
}

#[test]
fn donor_anchors_name_their_text_not_its_position() {
    // A behavior anchor is the unique donor text it quotes, wherever it is;
    // its line would make every unrelated upstream edit above it a ledger
    // change. A text a build does not state is absent from it, a text it
    // states twice is ambiguous.
    let donor = tempfile::tempdir().expect("donor fixture directory");
    fs::write(
        donor.path().join("dsig.c"),
        "/* moved */\nint anchor;\nint twice; int twice;\n",
    )
    .expect("donor fixture");
    let anchor = |source: &str, needle: &str| DonorAnchorRule {
        source: source.into(),
        needle: needle.into(),
    };
    assert_eq!(
        resolve_donor_anchor(donor.path(), &anchor("dsig.c", "int anchor;")),
        Ok(true)
    );
    assert_eq!(
        resolve_donor_anchor(donor.path(), &anchor("dsig.c", "int removed;")),
        Ok(false)
    );
    assert_eq!(
        resolve_donor_anchor(donor.path(), &anchor("removed.c", "int anchor;")),
        Ok(false)
    );
    let error = resolve_donor_anchor(donor.path(), &anchor("dsig.c", "int twice;")).unwrap_err();
    assert!(error.contains("2 times"), "{error}");
    assert!(resolve_donor_anchor(donor.path(), &anchor("../dsig.c", "int anchor;")).is_err());
}

#[test]
fn cli_option_parser_preserves_the_typed_option_contract() {
    // Name, aliases, help syntax, topic, type, and flags must drift together.
    let content = r#"static xmlSecAppCmdLineParam outputParam = {
    xmlSecAppCmdLineTopicAll,
    "--output",
    "-o",
    "--output <filename>\n\twrite result to file",
    xmlSecAppCmdLineParamTypeString,
    xmlSecAppCmdLineParamFlagNone,
    NULL
};"#;
    let options = extract_cli_options_from_content(content).expect("option must parse");
    assert_eq!(options.len(), 1);
    assert_eq!(options[0].name, "--output");
    assert!(options[0].detail.contains("\"-o\""));
    assert!(options[0].detail.contains("<filename>"));
    assert!(
        options[0]
            .detail
            .contains("xmlSecAppCmdLineParamTypeString")
    );
}

#[test]
fn deduplication_preserves_conditional_macro_variants() {
    // Alternative preprocessor branches are separate donor surface locations.
    let entries = deduplicate_surface(vec![
        item("macro", "XMLSEC_EXPORT", "exports.h", 41, "dllexport"),
        item("macro", "XMLSEC_EXPORT", "exports.h", 48, "dllimport"),
    ]);
    assert_eq!(entries.len(), 2);
}

#[test]
fn registry_predicate_covers_lifecycle_lookup_and_registration() {
    // Registry compatibility includes the complete public ID-list lifecycle.
    for name in [
        "xmlSecKeyDataIdsGet",
        "xmlSecKeyDataIdsGetEnabled",
        "xmlSecKeyDataIdsInit",
        "xmlSecKeyDataIdsShutdown",
        "xmlSecKeyDataIdsRegisterDefault",
        "xmlSecKeyDataIdsRegister",
        "xmlSecKeyDataIdsRegisterDisabled",
        "xmlSecTransformIdsGet",
        "xmlSecTransformIdsInit",
        "xmlSecTransformIdsShutdown",
        "xmlSecTransformIdsRegisterDefault",
        "xmlSecTransformIdsRegister",
        "xmlSecIORegisterCallbacks",
    ] {
        assert!(is_registry_api(name), "{name}");
    }
    assert!(!is_registry_api("xmlSecTransformGetName"));
}

#[test]
fn class_id_detection_uses_the_complete_macro_definition() {
    // Backend class IDs commonly put GetKlass() on a continuation line.
    assert!(is_class_id_macro(
        "xmlSecGCryptTransformAes128CbcId",
        "#define xmlSecGCryptTransformAes128CbcId \\\n             xmlSecGCryptTransformAes128CbcGetKlass()"
    ));
    assert!(is_class_id_macro(
        "xmlSecTransformAes128CbcId",
        "#define xmlSecTransformAes128CbcId xmlSecGCryptTransformAes128CbcId"
    ));
    assert!(!is_class_id_macro(
        "xmlSecKeyCheckId",
        "#define xmlSecKeyCheckId(key, keyId) ((key)->id == (keyId))"
    ));
}

#[test]
fn configured_header_substitutes_pinned_version_values() {
    // Installed header details must represent configure output, not @...@ tokens.
    let configure = r#"AC_INIT([xmlsec1],[1.3.14],[https://example.invalid])
XMLSEC_VERSION_MAJOR=$(echo $PACKAGE_VERSION | cut -d. -f1)
XMLSEC_VERSION_MINOR=$(echo $PACKAGE_VERSION | cut -d. -f2)
XMLSEC_VERSION_SUBMINOR=$(echo $PACKAGE_VERSION | cut -d. -f3)
XMLSEC_VERSION="$PACKAGE_VERSION"
XMLSEC_VERSION_CURRENT=$((10000 * XMLSEC_VERSION_MAJOR + 100 * XMLSEC_VERSION_MINOR + XMLSEC_VERSION_SUBMINOR))
XMLSEC_VERSION_INFO="${XMLSEC_VERSION_CURRENT}:0:0""#;
    let rendered = render_configured_header(
            "#define XMLSEC_VERSION \"@XMLSEC_VERSION@\"\n#define XMLSEC_VERSION_INFO \"@XMLSEC_VERSION_INFO@\"\n",
            configure,
        )
        .expect("known substitutions must render");
    assert!(rendered.contains("\"1.3.14\""));
    assert!(rendered.contains("\"10314:0:0\""));

    let error = render_configured_header("@UNKNOWN_VALUE@", configure)
        .expect_err("unknown substitutions must fail closed");
    assert!(error.contains("UNKNOWN_VALUE"), "{error}");

    // Master counts its compatible subminor versions in the libtool age.
    let template = "\"@XMLSEC_VERSION_INFO@\"";
    let aged = configure
        .replace("[1.3.14]", "[1.4.2]")
        .replace(":0:0", ":0:${XMLSEC_VERSION_SUBMINOR}");
    assert_eq!(
        render_configured_header(template, &aged).as_deref(),
        Ok("\"10402:0:2\"")
    );

    // Any other rule is a change to review, not a value to guess.
    let unknown = configure.replace(":0:0", ":1:0");
    let error =
        render_configured_header(template, &unknown).expect_err("an unknown rule must fail closed");
    assert!(error.contains("XMLSEC_VERSION_INFO"), "{error}");
}

#[test]
fn donor_snapshot_ignores_tracked_and_generated_worktree_changes() {
    // Extraction is commit-based: configure/build output and local edits in
    // the caller's checkout must neither contaminate nor block the ledger.
    let directory =
        env::temp_dir().join(format!("xml-sec-ledger-dirty-donor-{}", std::process::id()));
    if directory.exists() {
        fs::remove_dir_all(&directory).expect("stale donor fixture must be removable");
    }
    fs::create_dir_all(&directory).expect("fixture must be creatable");
    fs::write(directory.join("tracked.h"), "original\n").expect("fixture must be writable");
    fs::write(directory.join(".gitignore"), "generated/\n")
        .expect("ignore fixture must be writable");
    assert!(
        Command::new("git")
            .arg("init")
            .arg(&directory)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "-C",
                directory.to_str().unwrap(),
                "add",
                ".gitignore",
                "tracked.h"
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "-c",
                "user.name=Capability Ledger Test",
                "-c",
                "user.email=ledger@example.invalid",
                "-C",
                directory.to_str().unwrap(),
                "commit",
                "-m",
                "test fixture"
            ])
            .status()
            .unwrap()
            .success()
    );
    fs::create_dir_all(directory.join("generated")).expect("ignored fixture must be creatable");
    fs::write(directory.join("generated/header.h"), "generated\n")
        .expect("ignored fixture must be writable");
    fs::write(directory.join("tracked.h"), "modified\n").expect("fixture must be writable");
    let commit = Command::new("git")
        .args(["-C", directory.to_str().unwrap(), "rev-parse", "HEAD"])
        .output()
        .unwrap();
    let commit = String::from_utf8(commit.stdout).unwrap();
    let snapshot = snapshot_donor(&directory, commit.trim())
        .expect("dirty caller checkout must produce an immutable commit snapshot");
    assert_eq!(
        fs::read_to_string(snapshot.path().join("tracked.h")).unwrap(),
        "original\n"
    );
    assert!(!snapshot.path().join("generated").exists());
    assert_eq!(
        fs::read_to_string(directory.join("tracked.h")).unwrap(),
        "modified\n"
    );
    assert!(directory.join("generated/header.h").exists());
    fs::remove_dir_all(directory).expect("donor fixture must be removable");
}

#[test]
fn donor_clone_terminates_options_before_caller_paths() {
    // Caller-controlled paths must follow `--` so a leading dash cannot become a Git option.
    let command = donor_clone_command(Path::new("-donor"), Path::new("snapshot"));
    let args: Vec<_> = command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();

    assert_eq!(
        args,
        [
            "clone",
            "--quiet",
            "--no-checkout",
            "--",
            "-donor",
            "snapshot"
        ]
    );
}

#[test]
fn the_version_comes_from_the_donors_ac_init() {
    // The ledger describes whatever version the checked-out upstream declares;
    // only xmlsec1's own AC_INIT names it.
    assert_eq!(
        configured_version("AC_INIT([xmlsec1],[1.3.14],[http://www.aleksey.com/xmlsec])\n")
            .as_deref(),
        Some("1.3.14")
    );
    for configure in [
        "",
        "AC_INIT([other],[1.3.14])\n",
        "AC_INIT([xmlsec1],[])\n",
        "dnl AC_INIT([xmlsec1],[1.3.14])\n",
    ] {
        assert_eq!(configured_version(configure), None, "{configure:?}");
    }
}

#[test]
fn the_donor_is_read_at_its_checked_out_commit() {
    // Whatever commit the donor checkout has is the one generated from: the
    // ledger follows upstream as it is when the run checks it out.
    let directory =
        env::temp_dir().join(format!("xml-sec-ledger-donor-head-{}", std::process::id()));
    if directory.exists() {
        fs::remove_dir_all(&directory).expect("stale donor test directory must be removable");
    }
    fs::create_dir_all(&directory).expect("donor test directory must be creatable");
    fs::write(
        directory.join("configure.ac"),
        "AC_INIT([xmlsec1],[1.3.14])\n",
    )
    .expect("donor version fixture must be writable");
    assert!(
        Command::new("git")
            .arg("init")
            .arg(&directory)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["-C", directory.to_str().unwrap(), "add", "configure.ac"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "-c",
                "user.name=Capability Ledger Test",
                "-c",
                "user.email=ledger@example.invalid",
                "-C",
                directory.to_str().unwrap(),
                "commit",
                "-m",
                "test fixture",
            ])
            .status()
            .unwrap()
            .success()
    );

    let head = Command::new("git")
        .args(["-C", directory.to_str().unwrap(), "rev-parse", "HEAD"])
        .output()
        .unwrap();
    let head = String::from_utf8(head.stdout).unwrap();
    assert_eq!(donor_head(&directory).as_deref(), Ok(head.trim()));
    assert_eq!(donor_version(&directory).as_deref(), Ok("1.3.14"));
    fs::remove_dir_all(directory).expect("donor test directory must be removable");
}
