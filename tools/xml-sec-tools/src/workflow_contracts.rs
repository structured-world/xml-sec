//! Contracts the workflows and local actions must keep: build-cache writers,
//! fuzz corpus identities, evidence retention, oracle pins and the required
//! aggregate.
#![expect(
    clippy::expect_used,
    reason = "the stub tools these tests run exist and print what the checks parse; a failure is the test's failure"
)]

use crate::test_support::{jobs, literal_block, read, section};
use regex::Regex;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

fn pattern(source: &str) -> Regex {
    Regex::new(source).unwrap()
}

fn count(text: &str, needle: &str) -> usize {
    text.matches(needle).count()
}

#[test]
fn dependency_saving_precedes_successful_cleanup_with_failed_builds_retained() {
    // Reverse post-action order must save before cargo clean, never after it.
    let cache = read(".github/actions/rust-build-cache/action.yml");
    let cleanup = cache
        .find("uses: ./.github/actions/clean-build-output")
        .unwrap();
    let saving = cache.find("uses: Swatinem/rust-cache").unwrap();
    assert!(cleanup < saving);
    assert!(read(".github/actions/clean-build-output/action.yml").contains("post-if: success()"));
    assert!(cache.contains("shared-key: ${{ inputs.domain }}-${{ steps.image.outputs.identity }}"));
    assert!(cache.contains("save-if: ${{ inputs.save }}"));
    assert!(!cache.contains("add-rust-environment-hash-key: false"));
}

/// Runs the cleanup action script with a recording `cargo` whose behaviour is
/// `body`; returns whether the action succeeded and the arguments cargo saw.
fn cleanup(manifest: &str, toolchain: &str, body: &str) -> (bool, String) {
    let directory = tempfile::tempdir().unwrap();
    let calls = directory.path().join("calls");
    let cargo = directory.path().join("cargo");
    std::fs::write(
        &cargo,
        format!(
            "#!/bin/sh\nprintf '%s' \"$*\" > '{}'\n{body}\n",
            calls.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        directory.path().display(),
        std::env::var("PATH").unwrap()
    );
    let status = Command::new("node")
        .arg(crate::repo::root().join(".github/actions/clean-build-output/cleanup.mjs"))
        .env("PATH", path)
        .env("INPUT_MANIFEST", manifest)
        .env("INPUT_TOOLCHAIN", toolchain)
        .status()
        .expect("node runs this JavaScript action on GitHub runners");
    (
        status.success(),
        std::fs::read_to_string(calls).unwrap_or_default(),
    )
}

#[test]
fn cleanup_addresses_the_selected_workspace_and_propagates_process_failures() {
    // Cleanup may not touch another workspace or conceal a failed clean command.
    assert_eq!(
        cleanup("fuzz/Cargo.toml", "nightly", "exit 0"),
        (
            true,
            "+nightly clean --manifest-path fuzz/Cargo.toml".into()
        )
    );
    assert!(!cleanup("Cargo.toml", "stable", "exit 7").0);
    assert!(!cleanup("Cargo.toml", "stable", "kill -TERM $$").0);
    assert_eq!(cleanup("", "stable", "exit 0"), (false, String::new()));
}

#[test]
fn saving_dependencies_cannot_remove_the_toolchain_needed_by_post_cleanup() {
    // rust-cache bin cleanup can remove runner-provided Cargo and rustup shims.
    assert!(read(".github/actions/rust-build-cache/action.yml").contains("cache-bin: 'false'"));
}

#[test]
fn pr_smoke_uses_three_jobs_while_long_campaigns_retain_target_parallelism() {
    // Only runner granularity changes: every campaign target and FIPS remain.
    let workflow = read(".github/workflows/fuzz.yml");
    let expression = &pattern(r"target: \$\{\{ fromJSON\((.*?)\) \}\}")
        .captures(&workflow)
        .unwrap()[1];
    let arrays: Vec<Vec<String>> = pattern(r"'(\[[^']+\])'")
        .captures_iter(expression)
        .map(|array| serde_json::from_str(&array[1]).unwrap())
        .collect();
    assert_eq!(arrays[1], ["asan"]);
    assert_eq!(
        arrays[0],
        [
            "xmldsig_verify",
            "xml_semantics",
            "security_roundtrip",
            "transform_parameters",
            "xslt_execution",
            "key_formats",
            "policy_compilation",
            "provider_operations"
        ]
    );
    assert!(pattern(r"target: provider_operations\n\s+fips: true").is_match(&workflow));
    assert!(pattern(r"target: xmlsec_oracle\n\s+fips: false").is_match(&workflow));
    assert!(workflow.contains(r#"fuzz-security "$TARGET" "$MODE" --cache-managed"#));
}

#[test]
fn earlier_corpus_cache_identities_remain_independently_restorable() {
    // Grouping must not discard the evolving corpora already saved by target.
    let action = read(".github/actions/fuzz-corpus/action.yml");
    for target in [
        "xmldsig_verify",
        "xml_semantics",
        "security_roundtrip",
        "transform_parameters",
        "xslt_execution",
        "key_formats",
        "policy_compilation",
        "provider_operations",
        "xmlsec_oracle",
    ] {
        assert!(
            action.contains(&format!("path: fuzz/corpus/{target}\n")),
            "{target}"
        );
        assert!(
            action.contains(&format!(
                "restore-keys: fuzz-corpus-${{{{ runner.os }}}}-{target}-"
            )),
            "{target}"
        );
    }
    assert!(action.contains("provider_operations-${{ inputs.fips }}"));
}

#[test]
fn a_failed_fuzz_run_keeps_its_grown_corpus_although_the_cache_is_not_saved() {
    // actions/cache saves only on success; the artifact is the failed run's only copy.
    let workflow = read(".github/workflows/fuzz.yml");
    assert!(pattern(
        r"if: failure\(\)\n\s+uses: actions/upload-artifact@v7\n\s+with:\n\s+name: fuzz-corpus-[^\n]+\n\s+path: fuzz/corpus\n"
    )
    .is_match(&workflow));
}

#[test]
fn benchmark_and_fuzz_evidence_is_kept_for_one_day() {
    // These artifacts serve inspection of a recent run only; no later run reads them.
    let upload = pattern(
        r"uses: actions/upload-artifact@v7\n(?:\s+if: [^\n]+\n)?\s+with:\n\s+name: ([^\n]+)\n(?s:.*?)retention-days: (\d+)",
    );
    let evidence = pattern(r"^(benchmark-comparison|benchmark-smoke-|fuzz-)");
    let mut uploads = Vec::new();
    for file in ["ci.yml", "benchmark-comparison.yml", "fuzz.yml"] {
        let workflow = read(&format!(".github/workflows/{file}"));
        for upload in upload.captures_iter(&workflow) {
            if evidence.is_match(&upload[1]) {
                uploads.push((upload[1].to_owned(), upload[2].to_owned()));
            }
        }
    }
    assert_eq!(uploads.len(), 5, "{uploads:?}");
    for (name, days) in uploads {
        assert_eq!(days, "1", "{name}");
    }
}

#[test]
fn the_benchmark_observatory_deletes_its_site_artifact_after_deploying_it() {
    // The Pages artifact is consumed by the deployment of the same run only.
    let workflow = read(".github/workflows/benchmarks.yml");
    let deployed = workflow.find("uses: actions/deploy-pages@v5").unwrap();
    let deleted = workflow
        .find(r#"gh api --method DELETE "repos/$GITHUB_REPOSITORY/actions/artifacts/$id""#)
        .unwrap();
    assert!(deleted > deployed);
    assert!(workflow.contains("actions/runs/$GITHUB_RUN_ID/artifacts?name=github-pages"));
    assert!(workflow.contains("actions: write"));
}

#[test]
fn ordinary_jobs_have_one_matrix_writer_and_separate_instrumented_domains() {
    // Compatible readers share dependencies without partial feature writers racing.
    let workflow = read(".github/workflows/ci.yml");
    assert!(workflow.contains("save: ${{ matrix.block == 'extended' }}"));
    assert!(workflow.contains("save: ${{ !matrix.minimal }}"));
    assert!(pattern(r"domain: coverage\n\s+save: 'true'").is_match(&workflow));
    assert!(workflow.contains("xslt-conformance --cache-managed"));
    assert!(!workflow.contains("run: cargo clean"));
    assert!(workflow.contains("CARGO_TARGET_DIR: ${{ runner.temp }}/xslt-measurement"));
}

#[test]
fn cached_native_oracles_still_pass_installer_provenance_and_capability_validation() {
    // A cache hit must not bypass validation or share profiles, and an entry
    // belongs to the source commit and OpenSSL it was built from: a new pin,
    // a commit upstream master moves to, or a new OpenSSL release gets a new
    // entry instead of a rebuild on every run.
    let workflow = read(".github/workflows/ci.yml");
    // Coverage, the test blocks, the ledger, the XML interoperability job,
    // the upstream master job and the C packages job each build one oracle.
    assert_eq!(count(&workflow, "profile: modern"), 6);
    assert!(!pattern(r"if:.*cache-hit").is_match(&workflow));
    let action = read(".github/actions/xmlsec-oracle-cache/action.yml");
    assert!(action.contains("path: ${{ inputs.prefix }}"));
    assert!(action.contains(
        "${{ inputs.profile }}-${{ inputs.commit }}-${{ inputs.openssl }}-${{ hashFiles('tools/xml-sec-tools/src/install_xmlsec1.rs') }}"
    ));
    let uses = pattern(
        r"uses: \./\.github/actions/xmlsec-oracle-cache\n\s+with:\n\s+profile: modern\n\s+commit: \$\{\{ steps\.[a-z-]+\.outputs[^\n]+\}\}\n\s+openssl: \$\{\{ steps\.[a-z-]+\.outputs\.openssl \}\}\n\s+prefix: [^\n]+\n",
    );
    assert_eq!(uses.find_iter(&workflow).count(), 6);
    assert_eq!(count(&workflow, "xml-sec-tools -- install-xmlsec1\n"), 6);
}

/// Runs the runner-image action's script with `image` as `ImageOS`.
fn identity(image: Option<&str>) -> Option<String> {
    let action = read(".github/actions/runner-image/action.yml");
    let script = literal_block(&action, "      run: |\n", 8);
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("output");
    let mut command = Command::new("bash");
    command
        .args(["-e", "-c", &script])
        .env("GITHUB_OUTPUT", &output)
        .env_remove("ImageOS");
    if let Some(image) = image {
        command.env("ImageOS", image);
    }
    let status = command.status().unwrap();
    status
        .success()
        .then(|| std::fs::read_to_string(output).unwrap())
}

#[test]
fn runner_image_identity_is_read_at_runtime_rather_than_an_empty_env_context() {
    // Hosted-runner ImageOS is process environment, not a workflow env entry.
    assert!(!read(".github/workflows/ci.yml").contains("${{ env.ImageOS }}"));
    assert!(
        read(".github/actions/rust-build-cache/action.yml")
            .contains("steps.image.outputs.identity")
    );
    assert!(
        read(".github/actions/xmlsec-oracle-cache/action.yml")
            .contains("steps.image.outputs.identity")
    );
    for image in ["ubuntu24", "ubuntu26", "macos26", "win25"] {
        assert_eq!(identity(Some(image)), Some(format!("identity={image}\n")));
    }
    for image in [None, Some(""), Some("ubuntu24\nother=value")] {
        assert_eq!(identity(image), None, "{image:?}");
    }
}

/// Runs the apt-packages action's script with recording `sudo`, `timeout` and
/// `apt-get` stubs; `apt-get` call number N exits with `exits[N]` (0 past the
/// end). Returns whether the action succeeded, each apt-get call prefixed by
/// its time limit, and what the action exported to later steps; `Err` when
/// the stubs or the script cannot be set up or run.
fn apt(
    packages: &str,
    recommends: &str,
    refreshed: bool,
    exits: &[u8],
) -> std::io::Result<(bool, Vec<String>, String)> {
    apt_after(0, packages, recommends, refreshed, exits)
}

/// [`apt`] with the action's clock started `elapsed` seconds in, as bash
/// takes `SECONDS` from the environment.
fn apt_after(
    elapsed: u32,
    packages: &str,
    recommends: &str,
    refreshed: bool,
    exits: &[u8],
) -> std::io::Result<(bool, Vec<String>, String)> {
    let (success, calls, environment, _) =
        apt_run(elapsed, packages, recommends, refreshed, exits, None)?;
    Ok((success, calls, environment))
}

/// [`apt_after`] on a runner whose mirror list holds `mirrors`, or has none;
/// also returns the mirror list the action left. The runner's sources are
/// deb822 ones.
fn apt_run(
    elapsed: u32,
    packages: &str,
    recommends: &str,
    refreshed: bool,
    exits: &[u8],
    mirrors: Option<&str>,
) -> std::io::Result<(bool, Vec<String>, String, Option<String>)> {
    apt_on(
        true, elapsed, packages, recommends, refreshed, exits, mirrors,
    )
}

/// [`apt_run`] on a runner whose distribution sources are a deb822 file when
/// `deb822`, else a one-line list. Paths under the runner's directories read
/// `$DIR` in the calls returned.
fn apt_on(
    deb822: bool,
    elapsed: u32,
    packages: &str,
    recommends: &str,
    refreshed: bool,
    exits: &[u8],
    mirrors: Option<&str>,
) -> std::io::Result<(bool, Vec<String>, String, Option<String>)> {
    let action = read(".github/actions/apt-packages/action.yml");
    let script = literal_block(&action, "      run: |\n", 8);
    let directory = tempfile::tempdir()?;
    let etc = directory.path().join("etc");
    std::fs::create_dir_all(etc.join("sources.list.d"))?;
    std::fs::write(etc.join("sources.list"), "")?;
    // An image's third-party source, which the action must not read.
    std::fs::write(etc.join("sources.list.d/vendor.list"), "")?;
    if deb822 {
        std::fs::write(etc.join("sources.list.d/ubuntu.sources"), "")?;
    }
    let stub = |name: &str, body: String| {
        let path = directory.path().join(name);
        std::fs::write(&path, format!("#!/bin/bash\n{body}\n"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
    };
    let calls = directory.path().join("calls");
    stub("sudo", "exec \"$@\"".into())?;
    stub(
        "timeout",
        "[ \"$1\" = --kill-after=30 ] || exit 125\nLIMIT=$2 exec \"${@:3}\"".into(),
    )?;
    let codes: Vec<String> = exits.iter().map(u8::to_string).collect();
    stub(
        "apt-get",
        format!(
            "codes=({})\ncount={dir}/count\nn=$(cat \"$count\" 2>/dev/null || echo 0)\n\
             echo $((n + 1)) > \"$count\"\necho \"${{LIMIT:--}} $*\" >> {calls}\n\
             exit \"${{codes[$n]:-0}}\"",
            codes.join(" "),
            dir = directory.path().display(),
            calls = calls.display(),
        ),
    )?;
    let environment = directory.path().join("environment");
    let list = directory.path().join("apt-mirrors.txt");
    if let Some(mirrors) = mirrors {
        std::fs::write(&list, mirrors)?;
    }
    let mut command = Command::new("bash");
    command
        .args(["-e", "-c", &script])
        .env("MIRRORS", &list)
        .env(
            "PATH",
            format!(
                "{}:{}",
                directory.path().display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("GITHUB_ENV", &environment)
        .env("APT_ETC", &etc)
        .env("RUNNER_TEMP", directory.path())
        .env("PACKAGES", packages)
        .env("RECOMMENDS", recommends)
        .env("SECONDS", elapsed.to_string())
        .env_remove("APT_INDEX_REFRESHED");
    if refreshed {
        command.env("APT_INDEX_REFRESHED", "1");
    }
    let status = command.status()?;
    let calls = std::fs::read_to_string(calls).unwrap_or_default();
    let root = directory.path().display().to_string();
    Ok((
        status.success(),
        calls
            .lines()
            .map(|call| call.replace(&root, "$DIR"))
            .collect(),
        std::fs::read_to_string(environment).unwrap_or_default(),
        std::fs::read_to_string(list).ok(),
    ))
}

#[test]
fn a_retry_leaves_the_mirror_the_failed_attempt_used() -> std::io::Result<()> {
    // An Azure mirror sent valgrind at about 50 KB/s: apt's timeouts never
    // fire on a slow transfer, and the hosted runner's mirror list chose the
    // same mirror for every retry until the budget ran out. Each failed
    // attempt drops the mirror apt selects first and keeps the fallbacks.
    let azure = "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n\
                 https://archive.ubuntu.com/ubuntu/\tpriority:2\n\
                 https://security.ubuntu.com/ubuntu/\tpriority:3\n";
    let (success, calls, _, mirrors) =
        apt_run(0, "valgrind", "true", false, &[0, 124], Some(azure))?;
    assert!(success);
    assert_eq!(
        calls,
        [
            format!("120 {APT} update"),
            format!("300 {APT} install --yes valgrind"),
            format!("120 {APT} update"),
            format!("300 {APT} install --yes valgrind"),
        ]
    );
    assert_eq!(
        mirrors.as_deref(),
        Some(
            "https://archive.ubuntu.com/ubuntu/\tpriority:2\n\
             https://security.ubuntu.com/ubuntu/\tpriority:3\n"
        )
    );
    // The last mirror is never dropped: an empty list leaves apt no source.
    let (success, _, _, mirrors) = apt_run(
        0,
        "valgrind",
        "true",
        false,
        &[124, 124, 0],
        Some("https://archive.ubuntu.com/ubuntu/\tpriority:2\n"),
    )?;
    assert!(success);
    assert_eq!(
        mirrors.as_deref(),
        Some("https://archive.ubuntu.com/ubuntu/\tpriority:2\n")
    );
    // A first attempt that succeeds keeps the runner's own list, and a runner
    // without a mirror list does not get one.
    let (_, _, _, mirrors) = apt_run(0, "valgrind", "true", false, &[], Some(azure))?;
    assert_eq!(mirrors.as_deref(), Some(azure));
    let (success, _, _, mirrors) = apt_run(0, "valgrind", "true", false, &[0, 124], None)?;
    assert!(success);
    assert_eq!(mirrors, None);
    Ok(())
}

const APT: &str = "-q -o Acquire::Retries=3 -o Acquire::http::Timeout=30 \
    -o Acquire::https::Timeout=30 \
    -o Dir::Etc::SourceList=$DIR/etc/sources.list.d/ubuntu.sources \
    -o Dir::Etc::SourceParts=$DIR/apt-no-source-parts";

#[test]
fn apt_reads_only_the_distributions_sources() -> std::io::Result<()> {
    // A third-party repository on the runner image answered 403 and failed
    // every index refresh. The action reads the distribution's sources (the
    // deb822 file, or the one-line list on an image without one) and no
    // source parts, so packages come from the distribution's archive only.
    let (success, calls, _, _) = apt_on(true, 0, "mold", "true", false, &[], None)?;
    assert!(success);
    assert_eq!(
        calls,
        [
            format!("120 {APT} update"),
            format!("300 {APT} install --yes mold"),
        ]
    );
    let (success, calls, _, _) = apt_on(false, 0, "mold", "true", false, &[], None)?;
    assert!(success);
    let list = APT.replace("sources.list.d/ubuntu.sources", "sources.list");
    assert_eq!(
        calls,
        [
            format!("120 {list} update"),
            format!("300 {list} install --yes mold"),
        ]
    );
    Ok(())
}

#[test]
fn a_stalled_apt_attempt_is_cut_off_and_retried_with_a_fresh_index() -> std::io::Result<()> {
    // A mirror that stops answering held a fuzz job until its 35-minute limit:
    // every apt-get runs under a time limit (exit 124 when it fires), and the
    // index refresh that stalled is attempted again.
    let (success, calls, environment) = apt("softhsm2 valgrind", "true", false, &[124])?;
    assert!(success);
    assert_eq!(
        calls,
        [
            format!("120 {APT} update"),
            format!("120 {APT} update"),
            format!("300 {APT} install --yes softhsm2 valgrind"),
        ]
    );
    assert_eq!(environment, "APT_INDEX_REFRESHED=1\n");
    Ok(())
}

#[test]
fn apt_retries_fit_one_budget_that_leaves_the_job_time() -> std::io::Result<()> {
    // Per-attempt limits alone let three stalled installs outlast the 35-minute
    // fuzz job before the last retry starts; the whole action has a 600-second
    // budget, every attempt is cut to what remains of it, and none starts once
    // it is spent.
    let started = std::time::Instant::now();
    let (success, calls, _) = apt_after(550, "softhsm2", "true", false, &[])?;
    assert!(success);
    // Bash advances SECONDS on whole wall-clock seconds, so every second
    // boundary the run crosses (more than one on a loaded machine) leaves a
    // second less for a later call; the budget never grows.
    let crossed = u32::try_from(started.elapsed().as_secs()).expect("a short run") + 1;
    let limits: Vec<(u32, &str)> = calls
        .iter()
        .map(|call| {
            let (limit, command) = call.split_once(' ').expect("limit before command");
            (limit.parse().expect("numeric limit"), command)
        })
        .collect();
    assert_eq!(
        limits
            .iter()
            .map(|&(_, command)| command)
            .collect::<Vec<_>>(),
        [
            format!("{APT} update"),
            format!("{APT} install --yes softhsm2"),
        ]
    );
    assert!(
        limits
            .iter()
            .all(|&(limit, _)| limit <= 50 && limit + crossed >= 50),
        "{limits:?} after {crossed} second boundaries"
    );
    let (success, calls, environment) = apt_after(600, "softhsm2", "true", false, &[])?;
    assert!(!success);
    assert!(calls.is_empty(), "{calls:?}");
    assert_eq!(environment, "");
    Ok(())
}

#[test]
fn the_package_index_is_refreshed_once_per_job_unless_an_install_fails() -> std::io::Result<()> {
    // A later step installs from the index an earlier step refreshed; a failed
    // install refreshes it again, since the mirror may have changed under it.
    let (success, calls, _) = apt("mold", "false", true, &[])?;
    assert!(success);
    assert_eq!(
        calls,
        [format!(
            "300 {APT} install --yes --no-install-recommends mold"
        )]
    );
    let (success, calls, _) = apt("mold", "true", true, &[100])?;
    assert!(success);
    assert_eq!(
        calls,
        [
            format!("300 {APT} install --yes mold"),
            format!("120 {APT} update"),
            format!("300 {APT} install --yes mold"),
        ]
    );
    Ok(())
}

#[test]
fn apt_fails_the_step_after_three_attempts() -> std::io::Result<()> {
    // Retries are bounded: a mirror that never answers fails the job, it does
    // not let it continue without its packages.
    let (success, calls, environment) = apt("softhsm2", "true", false, &[124, 124, 124, 0])?;
    assert!(!success);
    assert_eq!(calls, vec![format!("120 {APT} update"); 3]);
    assert_eq!(environment, "");
    Ok(())
}

#[test]
fn every_package_installation_goes_through_the_bounded_apt_action() {
    // A direct apt-get bypasses the time limit and retries above.
    let mut files = Vec::new();
    for directory in [".github/workflows", ".github/actions"] {
        for entry in std::fs::read_dir(crate::repo::root().join(directory)).unwrap() {
            let path = entry.unwrap().path();
            files.push(if path.is_dir() {
                path.join("action.yml")
            } else {
                path
            });
        }
    }
    let owner = crate::repo::root().join(".github/actions/apt-packages/action.yml");
    for file in files.iter().filter(|file| **file != owner && file.exists()) {
        let text = std::fs::read_to_string(file).unwrap();
        assert!(!text.contains("apt-get"), "{}", file.display());
    }
    assert!(files.contains(&owner));
}

#[test]
fn every_nextest_installation_has_a_source_besides_the_release_download() {
    // GitHub's release storage refused the macOS nextest archive with HTTP 504
    // across a whole run while crates.io served the crate: a direct install
    // fails the job on that one download, the local action falls back to a
    // crates.io build and fails only when neither source installed nextest.
    let action = read(".github/actions/nextest/action.yml");
    assert!(
        pattern(
            r"- id: prebuilt\n\s+continue-on-error: true\n\s+uses: taiki-e/install-action@nextest\n"
        )
        .is_match(&action)
    );
    assert!(pattern(
        r"if: steps\.prebuilt\.outcome == 'failure'\n\s+shell: bash\n\s+run: \|\n\s+cargo install --locked cargo-nextest\n"
    )
    .is_match(&action));
    let required = action.find("cargo nextest --version").unwrap();
    assert!(required > action.find("cargo install --locked cargo-nextest").unwrap());
    assert!(!action[required..].contains("if:"));
    let owner = crate::repo::root().join(".github/actions/nextest/action.yml");
    for directory in [".github/workflows", ".github/actions"] {
        for entry in std::fs::read_dir(crate::repo::root().join(directory)).unwrap() {
            let path = entry.unwrap().path();
            let file = if path.is_dir() {
                path.join("action.yml")
            } else {
                path
            };
            if file == owner || !file.exists() {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            assert!(
                !text.contains("install-action@nextest") && !text.contains("cargo-nextest"),
                "{}",
                file.display()
            );
        }
    }
}

#[test]
fn the_heaviest_jobs_free_hosted_runner_disk_before_restoring_any_cache() {
    // Full-workspace builds beside the caches and the native oracle exhaust the
    // hosted image's disk; the space must be freed before anything is restored.
    let action = read(".github/actions/free-runner-disk/action.yml");
    assert!(action.contains("if: runner.os == 'Linux' && runner.environment == 'github-hosted'"));
    let workflow = read(".github/workflows/ci.yml");
    for job in ["coverage", "test-matrix"] {
        let body = section(&workflow, job);
        let freed = body
            .find("uses: ./.github/actions/free-runner-disk")
            .unwrap_or_else(|| panic!("{job} frees no disk"));
        for cache in ["rust-build-cache", "xmlsec-oracle-cache"] {
            let restored = body
                .find(&format!("uses: ./.github/actions/{cache}"))
                .unwrap();
            assert!(freed < restored, "{job}: {cache}");
        }
    }
}

/// Jobs outside the required aggregate: they report upstream drift and may
/// fail without blocking a merge.
const ADVISORY_JOBS: [&str; 3] = [
    "upstream-master",
    "asic-upstream-master",
    "asic-upstream-master-verification",
];

/// The id of the step in `body` that resolves the oracle revisions the
/// `oracle-revisions` arguments `selection` name (`release`, `main`, or
/// either with `libdigidocpp`), if any.
fn revision_step(body: &str, selection: &str) -> Option<String> {
    let command = format!("-- oracle-revisions {selection} >> \"$GITHUB_OUTPUT\"");
    let mut id = None;
    for line in body.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix("id: ") {
            id = Some(name.to_owned());
        }
        if line.ends_with(&command) {
            return id;
        }
    }
    None
}

#[test]
fn every_oracle_is_a_resolved_release_or_main_head() {
    // No libxmlsec1 or libxslt commit and no OpenSSL version is stored: every
    // required job builds the newest releases a step of its own resolves when
    // it runs, and the advisory jobs build the main heads. A checkout, a build
    // and its cache key all take the revision from that one step, so a
    // release landing mid-run cannot make them disagree. Only a job that
    // builds libdigidocpp resolves it, so its repository being unreachable
    // stops no other job.
    for stored in [
        "compatibility/libxslt-1.1.45-donor-commit.txt",
        "compatibility/libxmlsec1-donor-commit.txt",
    ] {
        assert!(!crate::repo::root().join(stored).exists(), "{stored}");
    }
    let install = read("tools/xml-sec-tools/src/install_xmlsec1.rs");
    assert!(!install.contains("OPENSSL_SHA256"));
    for (path, expected_builds) in [
        (".github/workflows/ci.yml", 6),
        (".github/workflows/fuzz.yml", 1),
    ] {
        let workflow = read(path);
        let mut builds = 0;
        for (job, body) in jobs(&workflow) {
            let build = if ADVISORY_JOBS.contains(&job.as_str()) {
                "main"
            } else {
                "release"
            };
            let step = revision_step(&body, build);
            let given = |name: &str| -> Vec<String> {
                body.lines()
                    .filter_map(|line| line.trim().strip_prefix(name))
                    .map(str::to_owned)
                    .collect()
            };
            let libxslt = given("repository: GNOME/libxslt");
            let modern = body.matches("XMLSEC1_MODERN_ORACLE:").count();
            builds += modern;
            // Every libxmlsec1 build is the job's build, resolved by the
            // installer: the required jobs build the release, the advisory
            // one master.
            let installer = if build == "main" { "master" } else { "release" };
            for revision in given("XMLSEC1_REVISION: ") {
                assert_eq!(revision, installer, "{path} {job}");
            }
            let digidoc = given("repository: open-eid/libdigidocpp").len();
            let digidoc_step = revision_step(&body, &format!("{build} libdigidocpp"));
            assert_eq!(digidoc_step.is_some(), digidoc > 0, "{path} {job}");
            if let Some(step) = digidoc_step {
                let checkout = format!(
                    "repository: open-eid/libdigidocpp\n          ref: ${{{{ steps.{step}.outputs.libdigidocpp }}}}\n"
                );
                assert_eq!(body.matches(&checkout).count(), digidoc, "{path} {job}");
            }
            if libxslt.is_empty() && !body.contains("xmlsec-oracle-cache") {
                // A build without a cache resolves the release itself and
                // fetches its own source.
                assert!(given("OPENSSL_REVISION: ").is_empty(), "{path} {job}");
                assert!(!body.contains("repository: lsh123/xmlsec"), "{path} {job}");
                continue;
            }
            let step = step.unwrap_or_else(|| panic!("{path} {job} resolves no {build} revisions"));
            for (repository, output) in [("GNOME/libxslt", "libxslt"), ("lsh123/xmlsec", "xmlsec1")]
            {
                let reference = format!("${{{{ steps.{step}.outputs.{output} }}}}");
                for checkout in body.split(&format!("repository: {repository}\n")).skip(1) {
                    let line = checkout.lines().next().unwrap().trim();
                    assert_eq!(line, format!("ref: {reference}"), "{path} {job}");
                }
            }
            let commit = format!("${{{{ steps.{step}.outputs.xmlsec1 }}}}");
            for key in given("commit: ") {
                assert_eq!(key, commit, "{path} {job}");
            }
            let openssl = format!("${{{{ steps.{step}.outputs.openssl }}}}");
            let revisions = given("OPENSSL_REVISION: ");
            assert_eq!(revisions.len(), modern, "{path} {job}");
            assert!(
                revisions.iter().all(|value| *value == openssl),
                "{path} {job}"
            );
            for key in given("openssl: ") {
                assert_eq!(key, openssl, "{path} {job}");
            }
        }
        assert_eq!(builds, expected_builds, "{path}");
    }
}

#[test]
fn a_job_that_runs_libdigidocpp_saves_no_shared_cache() {
    // Caches are saved after a job's last step, so what a compromised
    // libdigidocpp changed on disk would reach every job restoring them, the
    // libxmlsec1 oracle of other checks included. That holds for its master
    // in an advisory job as for its release in the required one.
    let workflow = read(".github/workflows/ci.yml");
    let mut compared = 0;
    for (job, body) in jobs(&workflow) {
        if !body.contains("repository: open-eid/libdigidocpp\n") {
            continue;
        }
        compared += 1;
        for saved in ["xmlsec-oracle-cache", "actions/cache", "save: "] {
            assert!(!body.contains(saved), "{job}: {saved}");
        }
    }
    assert_eq!(compared, 2);
    // The jobs give the build cache no `save` input, so the action's default
    // decides, and it must reach the step that saves.
    let cache = read(".github/actions/rust-build-cache/action.yml");
    let save: Vec<&str> = cache
        .lines()
        .skip_while(|line| *line != "  save:")
        .skip(1)
        .take_while(|line| line.starts_with("    "))
        .map(str::trim)
        .collect();
    assert!(save.contains(&"default: 'false'"), "{save:?}");
    assert!(cache.contains("save-if: ${{ inputs.save }}\n"));
}

/// Why the job `verifier` is no verification of `signing`'s container on a
/// machine without libdigidocpp's code.
fn verifier_problems(verifier: &str, signing: &str) -> Vec<&'static str> {
    let artifact = format!(
        "uses: actions/download-artifact@v8\n        with:\n          name: {signing}-container\n"
    );
    let values = |key: &str| -> Vec<&str> {
        verifier
            .lines()
            .filter_map(|line| line.trim_start().trim_start_matches("- ").strip_prefix(key))
            .collect()
    };
    let job_has = |line: &str| verifier.lines().any(|found| found == line);
    let checks = [
        // Only this repository is checked out, whatever another is called.
        (
            values("repository:").is_empty() && !verifier.contains("LIBDIGIDOCPP"),
            "source",
        ),
        (
            values("uses: ")
                == [
                    "actions/checkout@v7",
                    "dtolnay/rust-toolchain@stable",
                    "./.github/actions/rust-build-cache",
                    "actions/download-artifact@v8",
                    "actions/upload-artifact@v7",
                ],
            "uses",
        ),
        (job_has(&format!("    needs: {signing}")), "needs"),
        // At the job's indentation: a step's condition does not start the job.
        (job_has("    if: ${{ !cancelled() }}"), "if"),
        (verifier.contains(&artifact), "artifact"),
        (
            matches!(values("run:")[..], [only] if only
                .starts_with(" cargo run --quiet -p xml-sec-tools -- xades asic-verify ")),
            "run",
        ),
    ];
    checks
        .iter()
        .filter(|(holds, _)| !holds)
        .map(|(_, problem)| *problem)
        .collect()
}

#[test]
fn a_verifier_that_could_run_libdigidocpps_code_is_refused() {
    let workflow = read(".github/workflows/ci.yml");
    let verifier = section(&workflow, "asic-verification");
    let gate = "    if: ${{ !cancelled() }}\n";
    let checkout = "          persist-credentials: false\n";
    let step = "      - name: Verify the ASiC container";
    for (from, to, problem) in [
        // Another spelling of the repository is the same source.
        (
            checkout,
            format!("{checkout}          repository: open-eid/libdigidocpp.git\n"),
            "source",
        ),
        // A helper action could build it out of sight.
        (
            "./.github/actions/rust-build-cache",
            "./.github/actions/another".to_owned(),
            "uses",
        ),
        // So could a command of its own.
        (
            step,
            format!("      - run: ./build-libdigidocpp.sh\n{step}"),
            "run",
        ),
        // A step's condition does not start the job.
        (
            gate,
            format!(
                "    timeout-minutes: 60\n    env:\n        {}",
                gate.trim_start()
            ),
            "if",
        ),
    ] {
        let changed = verifier.replacen(from, &to, 1);
        assert_ne!(changed, verifier, "{from}");
        assert_eq!(verifier_problems(&changed, "asic-oracle"), [problem]);
    }
}

#[test]
fn a_container_libdigidocpp_signed_is_verified_where_its_code_never_ran() {
    // On the machine that built and ran libdigidocpp, its code could have
    // changed the verifier or its inputs. The container leaves that machine as
    // an artifact, and a job without libdigidocpp's source builds the verifier.
    // It runs also when the comparison reported a difference, so one direction
    // never hides the other.
    let workflow = read(".github/workflows/ci.yml");
    for (signing, verifying) in [
        ("asic-oracle", "asic-verification"),
        ("asic-upstream-master", "asic-upstream-master-verification"),
    ] {
        let signer = section(&workflow, signing);
        assert!(signer.contains("-- xades asic --results"), "{signing}");
        assert!(!signer.contains("xades asic-verify"), "{signing}");
        let artifact = format!("name: {signing}-container\n");
        assert_eq!(count(signer, &artifact), 1, "{signing}");

        let verifier = section(&workflow, verifying);
        assert_eq!(
            verifier_problems(verifier, signing),
            Vec::<&str>::new(),
            "{verifying}"
        );
        // The logs a failure names are on the runner: both jobs keep them.
        for (body, reports) in [(signer, "xades-asic"), (verifier, "xades-asic-verify")] {
            let path = format!("${{{{ runner.temp }}}}/{reports}\n");
            assert_eq!(count(body, &path), 1, "{signing} {reports}");
        }
    }
}

#[test]
fn every_libxmlsec1_build_names_its_build_and_no_job_overrides_it() {
    // The installer resolves the build it is asked for and records it, so the
    // C and header checks know which build they compare against: every
    // install in CI names its job's build (the workflow-wide value covers the
    // fuzzing jobs), and no repository variable or dispatch input replaces
    // it. Six checkouts in CI, the advisory one included, none in fuzzing.
    for (path, expected) in [
        (".github/workflows/ci.yml", 6),
        (".github/workflows/fuzz.yml", 0),
    ] {
        let workflow = read(path);
        assert!(!workflow.contains("vars.XMLSEC1_REVISION"), "{path}");
        assert!(!workflow.contains("inputs.xmlsec1_revision"), "{path}");
        assert!(!workflow.contains("libxmlsec1-donor-commit"), "{path}");
        let global = workflow.contains("\n  XMLSEC1_REVISION: release\n");
        let mut checkouts = 0;
        for (job, body) in jobs(&workflow) {
            checkouts += body.matches("repository: lsh123/xmlsec\n").count();
            let installs = body.matches("-- install-xmlsec1").count();
            let given = body
                .lines()
                .filter(|line| line.trim().starts_with("XMLSEC1_REVISION: "))
                .count();
            if !global {
                assert_eq!(installs, given, "{path} {job}");
            }
        }
        assert_eq!(checkouts, expected, "{path}");
        assert!(!workflow.contains("xmlsec1-master"), "{path}");
    }
}

#[test]
fn the_required_aggregate_reaches_every_job_and_checks_every_direct_result() {
    // These owned workflow blocks use single-line needs; fail on an unconnected
    // job rather than accepting a green subset of the qualification graph.
    let workflow = read(".github/workflows/ci.yml");
    let jobs = jobs(&workflow);
    assert!(jobs.len() > 10);
    let needs = |body: &str| -> Vec<String> {
        body.lines()
            .find_map(|line| line.strip_prefix("    needs: "))
            .map(|value| {
                value
                    .trim_matches(['[', ']'])
                    .split(',')
                    .map(|need| need.trim().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut pending = vec!["test".to_owned()];
    while let Some(name) = pending.pop() {
        let (_, body) = jobs
            .iter()
            .find(|(job, _)| *job == name)
            .unwrap_or_else(|| panic!("unknown job {name}"));
        if seen.insert(name) {
            pending.extend(needs(body));
        }
    }
    // Advisory jobs are the one named exception, and they must stay outside.
    let all: std::collections::BTreeSet<String> = jobs
        .iter()
        .map(|(name, _)| name.clone())
        .filter(|name| !ADVISORY_JOBS.contains(&name.as_str()))
        .collect();
    assert_eq!(seen, all);
    for advisory in ADVISORY_JOBS {
        assert!(jobs.iter().any(|(name, _)| name == advisory), "{advisory}");
    }
    let (_, aggregate) = jobs.iter().find(|(name, _)| name == "test").unwrap();
    assert!(aggregate.contains("if: ${{ always() }}"));
    for name in needs(aggregate) {
        assert!(
            aggregate.contains(&format!(
                r#"test "${{{{ needs.{name}.result }}}}" = "success""#
            )),
            "{name}"
        );
    }
}
