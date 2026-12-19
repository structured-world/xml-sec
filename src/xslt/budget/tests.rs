#![expect(
    clippy::expect_used,
    reason = "the meters these tests build start within their budgets; a refusal is the test's failure"
)]

use super::*;

#[test]
fn serialized_bytes_are_admitted_before_output_work() {
    // The output quota is independent, but serialization still consumes the
    // caller's aggregate execution remainder before any bytes are written.
    let mut limits = execution_budget(1024);
    limits.serialized_bytes = 128;
    let mut meter = Meter::new(limits, 0)
        .expect("empty source fits the budget")
        .with_work_ceiling(31);
    assert!(matches!(
        meter.charge(BudgetKind::SerializedBytes, 32),
        Err(Error::Budget {
            kind: BudgetKind::AggregateWork,
            limit: 31,
            actual: 32
        })
    ));
    assert_eq!(
        meter
            .usage(BudgetKind::SerializedBytes)
            .expect("serialized bytes have a usage counter")
            .0,
        0
    );
}

#[test]
fn a_refusal_past_the_offer_names_the_limit_that_set_it() {
    // Six parser bytes and five work bytes are left, so a check is offered
    // five. One that needs seven is refused by the work ceiling, which set
    // the offer, not by the parser limit, which would still have admitted six.
    let mut parse = ParseWork::of(6, XmlBaseBudget::UNBOUNDED, 5);
    let refused = parse.charge_reported(Reported::<(), _> {
        outcome: Err(Error::Budget {
            kind: BudgetKind::ParseWorkBytes,
            limit: 5,
            actual: 7,
        }),
        usage: ParseUsage::default(),
    });
    assert!(
        matches!(
            refused,
            Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                ..
            })
        ),
        "{refused:?}"
    );
    // Where the parser limit set the offer, its refusal is reported.
    let mut parse = ParseWork::of(5, XmlBaseBudget::UNBOUNDED, 6);
    let refused = parse.charge_reported(Reported::<(), _> {
        outcome: Err(Error::Budget {
            kind: BudgetKind::ParseWorkBytes,
            limit: 5,
            actual: 7,
        }),
        usage: ParseUsage::default(),
    });
    assert!(
        matches!(
            refused,
            Err(Error::Budget {
                kind: BudgetKind::ParseWorkBytes,
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn a_pass_whose_parts_sum_past_any_count_is_refused() {
    // A reported pass's parser work and xml:base bytes are each held only to
    // their own limit; their sum past the largest count is past the ceiling,
    // not a wrapped small total.
    let mut meter = Meter::new(execution_budget(1024), 0)
        .expect("empty source fits the budget")
        .with_work_ceiling(usize::MAX);
    let refused = meter.charge_reported_parse_work(Reported {
        outcome: Ok(()),
        usage: ParseUsage {
            parse_work_bytes: usize::MAX / 2 + 1,
            xml_base_bytes: usize::MAX / 2 + 1,
        },
    });
    assert!(
        matches!(
            refused,
            Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                actual: usize::MAX,
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(meter.work_remaining(), 0);
}

#[test]
fn an_xml_base_resolution_spends_what_it_takes_of_the_ceiling() {
    // "child/" against "https://example.org/a/" reads 29 octets and could
    // write three times as many, 87: a ceiling of 116 holds both and admits
    // it, spending the 29 read and the 28 written. One less refuses it as the
    // ceiling's before it is built, spending nothing.
    let base = "https://example.org/a/";
    let resolve = |ceiling| {
        let mut meter = Meter::new(execution_budget(1024), 0)
            .expect("empty source fits the budget")
            .with_work_ceiling(ceiling);
        let resolved = meter.resolve_xml_base(Some(base), "child/", 1);
        (resolved, meter.work_remaining())
    };
    let (resolved, left) = resolve(116);
    assert_eq!(
        (resolved.ok().as_deref(), left),
        (Some("https://example.org/a/child/"), 116 - 57)
    );
    let (refused, left) = resolve(115);
    assert!(
        matches!(
            refused,
            Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                limit: 115,
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(left, 115);
}

#[test]
fn a_loaded_documents_xml_base_past_the_ceiling_is_the_ceilings() {
    // The engine was offered the ceiling's remainder for xml:base, below the
    // XML Base limit's: a pass that needed more was refused by the ceiling,
    // not by the XML Base limit that had room.
    let mut meter = Meter::new(execution_budget(1024), 0)
        .expect("empty source fits the budget")
        .with_work_ceiling(10)
        .with_xml_base(XmlBaseBudget {
            components: 8,
            bytes: 100,
        });
    assert_eq!(meter.xml_base_remaining().bytes, 10);
    let refused = meter.charge_reported_parse_work(Reported::<(), _> {
        outcome: Err(Error::Budget {
            kind: BudgetKind::XmlBaseBytes,
            limit: 10,
            actual: 11,
        }),
        usage: ParseUsage {
            parse_work_bytes: 0,
            xml_base_bytes: 10,
        },
    });
    assert!(
        matches!(
            refused,
            Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                limit: 10,
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(meter.work_remaining(), 0);
}

#[test]
fn a_resolved_xml_base_keeps_no_more_storage_than_it_is_charged() {
    // Removing dot segments leaves `a` in storage sized for `part/../a`; a
    // parse keeps the URI charged at its length, so it holds no more.
    let mut parse = ParseWork::of(usize::MAX, XmlBaseBudget::UNBOUNDED, usize::MAX);
    let resolved = parse
        .resolve_xml_base(None, "part/../a", 1)
        .expect("the resolution fits");
    assert_eq!(resolved, "a");
    assert_eq!(resolved.capacity(), resolved.len());
}

#[test]
fn an_xml_base_resolution_is_built_only_within_the_most_it_can_write() {
    // Without a base, `a` reads two bytes (with the separator) and could
    // write six. Under either the XML Base limit or the work ceiling, eight
    // bytes admit it, and it spends the three it read and wrote.
    for (bytes, work) in [(8, usize::MAX), (usize::MAX, 8)] {
        let mut parse = ParseWork::of(
            usize::MAX,
            XmlBaseBudget {
                components: 1,
                bytes,
            },
            work,
        );
        assert_eq!(
            parse
                .resolve_xml_base(None, "a", 1)
                .expect("the resolution fits"),
            "a"
        );
        assert_eq!(parse.usage().xml_base_bytes, 3);
    }
    // Seven refuse it before it is built, as the limit that has less, and
    // nothing is spent: building it could have written past what was left.
    for (bytes, work, kind) in [
        (7, usize::MAX, BudgetKind::XmlBaseBytes),
        (usize::MAX, 7, BudgetKind::AggregateWork),
    ] {
        let mut parse = ParseWork::of(
            usize::MAX,
            XmlBaseBudget {
                components: 1,
                bytes,
            },
            work,
        );
        let refused = parse.resolve_xml_base(None, "a", 1);
        assert!(
            matches!(refused, Err(Error::Budget { kind: refused_kind, limit: 7, .. }) if refused_kind == kind),
            "{refused:?}"
        );
        assert_eq!(parse.usage().xml_base_bytes, 0);
    }
}

#[test]
fn parsing_and_xml_base_spend_one_work_ceiling() {
    // Each kind fits its own limit, but the ceiling holds them together: after
    // 40 bytes of parsing, a resolution reading 29 bytes and writing up to 87
    // passes a ceiling of 90 and is refused, and what is left shrinks for
    // both kinds.
    let mut work = ParseWork::of(
        80,
        XmlBaseBudget {
            components: 8,
            bytes: 1000,
        },
        90,
    );
    work.charge(40).expect("parsing fits both limits");
    assert_eq!(work.remaining(), 40);
    assert_eq!(work.xml_base_remaining().bytes, 50);
    let refused = work.resolve_xml_base(Some("https://example.org/a/"), "child/", 1);
    assert!(
        matches!(
            refused,
            Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                limit: 90,
                ..
            })
        ),
        "{refused:?}"
    );
    // It is refused before it reads or builds anything, so it spends nothing.
    assert_eq!(work.usage().xml_base_bytes, 0);
    assert_eq!(work.remaining(), 40);
}

#[test]
fn parsing_and_xml_base_are_execution_work() {
    // Both spend the execution's aggregate work ceiling (above), so a caller
    // classifying a budget error by kind counts them with the others.
    assert!(BudgetKind::ParseWorkBytes.is_execution_work());
    assert!(BudgetKind::XmlBaseBytes.is_execution_work());
    assert!(!BudgetKind::OwnedBytes.is_execution_work());
}

#[test]
fn a_loaded_documents_shared_refusal_is_the_ceilings() {
    // A document() parse offered the ceiling's remainder as the bound of its
    // parsing and xml:base together refuses at that bound; the execution
    // reports the refusal as its ceiling's, with the ceiling spent.
    let mut meter = Meter::new(execution_budget(1024), 0)
        .expect("empty source fits the budget")
        .with_work_ceiling(10);
    let refused = meter.charge_reported_parse_work(Reported::<(), _> {
        outcome: Err(Error::Budget {
            kind: BudgetKind::AggregateWork,
            limit: 10,
            actual: 12,
        }),
        usage: ParseUsage {
            parse_work_bytes: 6,
            xml_base_bytes: 4,
        },
    });
    assert!(
        matches!(
            refused,
            Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                limit: 10,
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(meter.work_remaining(), 0);
}

#[test]
fn a_loaded_documents_parser_refusal_counts_its_xml_base_too() {
    // The parser's refusal names its own work only; relabelled as the
    // ceiling's, the total adds the xml:base the same pass resolved, which
    // spent the same ceiling.
    let mut meter = Meter::new(execution_budget(1024), 0)
        .expect("empty source fits the budget")
        .with_work_ceiling(10);
    let refused = meter.charge_reported_parse_work(Reported::<(), _> {
        outcome: Err(Error::Budget {
            kind: BudgetKind::ParseWorkBytes,
            limit: 10,
            actual: 11,
        }),
        usage: ParseUsage {
            parse_work_bytes: 6,
            xml_base_bytes: 4,
        },
    });
    assert!(
        matches!(
            refused,
            Err(Error::Budget {
                kind: BudgetKind::AggregateWork,
                limit: 10,
                actual: 15,
            })
        ),
        "{refused:?}"
    );
}

fn execution_budget(owned_bytes: usize) -> ExecutionBudget {
    ExecutionBudget {
        source_bytes: 64,
        external_documents: 0,
        recursion_depth: 1,
        xpath_evaluations: 0,
        xpath_operations: 0,
        extension_operations: 0,
        pattern_evaluations: 0,
        template_applications: 0,
        sort_comparisons: 0,
        key_entries: 0,
        result_nodes: 0,
        serialized_bytes: 0,
        messages: 0,
        owned_bytes,
    }
}

#[test]
fn meter_rejects_initial_source_ownership_above_its_limit() {
    assert!(Meter::new(execution_budget(8), 8).is_ok());
    assert!(matches!(
        Meter::new(execution_budget(7), 8),
        Err(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            limit: 7,
            actual: 8,
        })
    ));
}

#[test]
fn failed_vec_replacement_shortfall_rolls_back_accounting() {
    // An allocator may grant more capacity than Vec::try_reserve_exact requests. Rejecting
    // that temporary replacement must restore the meter before the replacement is dropped.
    let mut meter = Meter::new(execution_budget(10), 0).expect("meter initializes");
    meter
        .charge(BudgetKind::OwnedBytes, 8)
        .expect("requested growth fits");
    assert!(matches!(
        reconcile_replacement_growth(&mut meter, 8, 12),
        Err(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            limit: 10,
            actual: 12,
        })
    ));
    assert_eq!(
        meter
            .usage(BudgetKind::OwnedBytes)
            .expect("owned-byte usage is available"),
        (0, 10)
    );
    meter
        .charge(BudgetKind::OwnedBytes, 10)
        .expect("failed replacement leaves the original allowance available");
}

#[test]
fn overflowing_replacement_shortfall_releases_the_provisional_charge() {
    // check_additional saturates at usize::MAX, while charge detects the arithmetic overflow.
    // The replacement's provisional reservation must still be released on that error path.
    let mut meter = Meter::new(execution_budget(usize::MAX), 0).expect("meter initializes");
    meter
        .charge(BudgetKind::OwnedBytes, usize::MAX - 2)
        .expect("baseline fits");
    meter
        .charge(BudgetKind::OwnedBytes, 1)
        .expect("provisional replacement charge fits");

    assert!(matches!(
        reconcile_replacement_growth(&mut meter, 1, 3),
        Err(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            limit: usize::MAX,
            actual: usize::MAX,
        })
    ));
    assert_eq!(
        meter
            .usage(BudgetKind::OwnedBytes)
            .expect("owned-byte usage is available"),
        (usize::MAX - 2, usize::MAX)
    );
}

#[test]
fn metered_string_growth_fails_before_replacing_the_live_buffer() {
    let mut value = String::with_capacity(8);
    value.push_str("12345678");
    let original_capacity = value.capacity();
    let mut meter =
        Meter::new(execution_budget(original_capacity + 4), 0).expect("meter initializes");
    meter
        .charge(BudgetKind::OwnedBytes, original_capacity)
        .expect("existing allocation is retained");

    assert!(matches!(
        append_metered_string(&mut value, "5678", &mut meter),
        Err(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            ..
        })
    ));
    assert_eq!(value, "12345678");
    assert_eq!(value.capacity(), original_capacity);
}

#[test]
fn overflowing_owned_charge_leaves_the_meter_fail_closed() {
    let mut meter = Meter::new(execution_budget(usize::MAX), 1).expect("meter initializes");

    assert!(matches!(
        meter.charge(BudgetKind::OwnedBytes, usize::MAX),
        Err(Error::Budget {
            kind: BudgetKind::OwnedBytes,
            limit: usize::MAX,
            actual: usize::MAX,
        })
    ));
    assert_eq!(
        meter
            .usage(BudgetKind::OwnedBytes)
            .expect("owned-byte usage is available"),
        (usize::MAX, usize::MAX)
    );
    assert!(meter.charge(BudgetKind::OwnedBytes, 1).is_err());
}
