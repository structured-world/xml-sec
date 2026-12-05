use super::{Lines, ReportCommand, export_args, report_command};

/// The command line cargo-llvm-cov 0.9 prints with `-v`, cut to two objects.
const LOG: &str = "info: cargo-llvm-cov currently setting cfg(coverage)\n     Running \
`/tc/bin/llvm-cov report -use-color=0 -instr-profile=/r/target/r.profdata -object \
target/debug/build/a/1/out/a-1 -object 'target/debug/lib a.so' -ignore-filename-regex \
'/rustc/([0-9a-f]+)/|^/r/target($|/)'`\n";

#[test]
fn the_report_command_names_the_objects_profile_and_source_filter() {
    // cargo-llvm-cov decides what the report covers; its command is reused
    // whole, shell quoting included.
    assert_eq!(
        report_command(LOG).unwrap(),
        ReportCommand {
            llvm_cov: "/tc/bin/llvm-cov".into(),
            profile: "/r/target/r.profdata".into(),
            objects: vec![
                "target/debug/build/a/1/out/a-1".into(),
                "target/debug/lib a.so".into()
            ],
            ignore: vec!["/rustc/([0-9a-f]+)/|^/r/target($|/)".into()],
        }
    );
    // Without the command, or without objects, there is nothing to measure.
    assert!(report_command("Finished report saved to x\n").is_err());
    assert!(report_command("Running `/tc/llvm-cov report -instr-profile=p`\n").is_err());
    assert!(report_command("Running `/tc/llvm-cov report -object a`\n").is_err());
}

#[test]
fn an_llvm_cov_path_with_a_space_is_read_as_one_word() {
    // cargo-llvm-cov shell-quotes the executable it runs, so a toolchain
    // under a path with a space prints a quoted first word; its subcommand
    // is the second word after shell parsing, not after a whitespace split.
    let log = "Running `'/opt/llvm tools/bin/llvm-cov' export -instr-profile=p -object a`\n";
    let command = report_command(log).unwrap();
    assert_eq!(command.llvm_cov, "/opt/llvm tools/bin/llvm-cov");
    assert_eq!(command.objects, ["a"]);
}

#[test]
fn each_object_is_exported_alone_with_the_same_profile_and_filter() {
    let command = report_command(LOG).unwrap();
    assert_eq!(
        export_args(&command, "target/debug/lib a.so"),
        [
            "export",
            "-format=lcov",
            "-skip-functions",
            "-instr-profile=/r/target/r.profdata",
            "-ignore-filename-regex=/rustc/([0-9a-f]+)/|^/r/target($|/)",
            "-object",
            "target/debug/lib a.so",
        ]
    );
}

#[test]
fn a_line_is_covered_when_any_object_executed_it() {
    // Two objects share a source, as an `#[no_mangle]` function does: the
    // first never executed line 2 and the second did; line 3 is executable
    // only in the second, line 4 nowhere executed.
    let mut lines = Lines::default();
    lines
        .merge("SF:/r/a.rs\nDA:1,5\nDA:2,0\nLF:2\nLH:1\nend_of_record\n")
        .unwrap();
    lines
        .merge("SF:/r/a.rs\nDA:2,3\nDA:3,1\nDA:4,0\nend_of_record\nSF:/r/b.rs\nDA:7,0\nend_of_record\n")
        .unwrap();
    assert_eq!(lines.totals(), (5, 3));
    assert_eq!(lines.sources().collect::<Vec<_>>(), ["/r/a.rs", "/r/b.rs"]);
    assert_eq!(
        lines.lcov(),
        "SF:/r/a.rs\nDA:1,5\nDA:2,3\nDA:3,1\nDA:4,0\nLF:4\nLH:3\nend_of_record\n\
         SF:/r/b.rs\nDA:7,0\nLF:1\nLH:0\nend_of_record\n"
    );
}

#[test]
fn a_malformed_export_is_refused() {
    for lcov in [
        "DA:1,1\n",
        "SF:/r/a.rs\nDA:1\n",
        "SF:/r/a.rs\nDA:x,1\n",
        "SF:/r/a.rs\nDA:1,-1\n",
        "SF:/r/a.rs\nDA:1,1\nend_of_record\nDA:2,1\n",
    ] {
        assert!(Lines::default().merge(lcov).is_err(), "{lcov:?}");
    }
    let mut lines = Lines::default();
    lines
        .merge(&format!("SF:/r/a.rs\nDA:1,{}\n", u64::MAX))
        .unwrap();
    assert!(lines.merge("SF:/r/a.rs\nDA:1,1\n").is_err());
}
