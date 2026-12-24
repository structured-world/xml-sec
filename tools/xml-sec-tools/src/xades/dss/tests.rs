use super::{
    Failure, Origin, Release, fetch, from_either_origin, newest_release_of, probe_maven,
    unpack_arguments,
};

#[test]
fn the_mirror_serves_the_rest_of_a_run_maven_central_refuses() {
    // CI met 429 answers from Maven Central for all of eight and a half
    // minutes of retries. The refused download must come from the mirror, and
    // so must every later one, rather than wait Central out again each time.
    let mut origin = Origin::Central;
    let mut asked = Vec::new();
    for _ in 0..2 {
        let served = from_either_origin(&mut origin, |origin| {
            asked.push(origin);
            match origin {
                Origin::Central => Err(Failure::Transfer("429".to_owned())),
                Origin::Mirror => Ok("metadata"),
            }
        });
        assert_eq!(served, Ok("metadata"));
    }
    assert_eq!(asked, [Origin::Central, Origin::Mirror, Origin::Mirror]);
}

#[test]
fn a_run_maven_central_answers_never_asks_the_mirror() {
    // The mirror may lag behind the newest release, so it is only a fallback.
    let mut origin = Origin::Central;
    let served = from_either_origin(&mut origin, |origin| Ok(origin.base()));
    assert_eq!(served, Ok(Origin::Central.base()));
    assert_eq!(origin, Origin::Central);
}

#[test]
fn a_failure_the_mirror_cannot_answer_ends_the_run() {
    // A missing artifact or a command that did not run once moved the run to
    // the mirror and was reported as a refusal of Maven Central.
    let mut origin = Origin::Central;
    let mut asked = Vec::new();
    let failed: Result<(), String> = from_either_origin(&mut origin, |origin| {
        asked.push(origin);
        Err(Failure::Other("no such artifact".to_owned()))
    });
    assert_eq!(failed, Err("no such artifact".to_owned()));
    assert_eq!(asked, [Origin::Central]);
    assert_eq!(origin, Origin::Central);
}

#[test]
fn a_run_both_origins_refuse_reports_both() {
    let mut origin = Origin::Central;
    let refused: Result<(), String> = from_either_origin(&mut origin, |origin| {
        Err(Failure::Transfer(format!("{origin:?} refused")))
    });
    let error = refused.expect_err("neither origin served it");
    assert!(error.contains("Central refused"), "{error}");
    assert!(error.contains("Mirror refused"), "{error}");
}

#[test]
fn maven_downloads_from_the_origin_of_the_run() -> Result<(), Box<dyn std::error::Error>> {
    // Maven fetches the dependencies itself: switching only the metadata
    // downloads would leave it asking the origin that refused them. The
    // settings are global ones, since user ones would replace the proxies and
    // mirrors of the person running it; they keep the block on plain HTTP of
    // the installation's settings they stand in for.
    let corpus = crate::xades::Corpus::from_env();
    let settings = corpus.package().join("dss/mirror-settings.xml");
    let passes_settings = |origin| {
        let release = Release {
            origin,
            dss: "6.5.2".into(),
            maven: "3.9.9".into(),
            slf4j: "2.0.17".into(),
            dependency_plugin: "3.9.0".into(),
        };
        probe_maven(&corpus, &release)
            .windows(2)
            .any(|pair| pair[0] == "-gs" && pair[1] == settings.as_os_str())
    };
    assert!(passes_settings(Origin::Mirror));
    assert!(!passes_settings(Origin::Central));
    let text = std::fs::read_to_string(&settings)?;
    let document = crate::xades::xml::parse(&text, "Maven settings")?;
    let value = |name: &str| -> Vec<String> {
        crate::xades::xml::below(document.root_element(), name, None)
            .filter_map(|node| node.text().map(str::to_owned))
            .collect()
    };
    assert_eq!(value("url"), [Origin::Mirror.base(), "http://0.0.0.0/"]);
    assert_eq!(value("mirrorOf"), ["central", "external:http:*"]);
    assert_eq!(value("blocked"), ["true"]);
    Ok(())
}

#[test]
fn validation_resources_are_unpacked_into_every_results_directory() {
    // The dependency plugin keeps its unpack marker beside the probe project
    // and keys it on the artifact and the include patterns, not on the
    // destination, so a run into a new results directory would find the
    // marker and unpack nothing there: the unpack overwrites instead.
    let release = Release {
        origin: Origin::Central,
        dss: "6.5.2".into(),
        maven: "3.9.9".into(),
        slf4j: "2.0.17".into(),
        dependency_plugin: "3.9.0".into(),
    };
    let arguments = unpack_arguments(
        &release,
        &["a.xml", "b.xml"],
        std::path::Path::new("/results/second"),
    );
    let text: Vec<String> = arguments
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    assert!(
        text.contains(&"-Dmdep.overWriteReleases=true".to_owned()),
        "{text:?}"
    );
    assert!(
        text.contains(&"-DoutputDirectory=/results/second".to_owned()),
        "{text:?}"
    );
    assert!(
        text.contains(&"-Dmdep.unpack.includes=validation/a.xml,validation/b.xml".to_owned()),
        "{text:?}"
    );
}

#[test]
fn a_fetch_from_the_last_origin_waits_out_a_burst_of_rate_limits() {
    // CI met six 429 answers within 31 seconds: curl's backoff of 1, 2, 4, 8
    // and 16 seconds without Retry-After. Nothing stands behind the mirror,
    // so its retries must keep trying for minutes, bounded by an overall
    // ceiling, before the run fails.
    let args: Vec<String> = fetch(Origin::Mirror, "metadata.xml", "out.xml".as_ref())
        .into_iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let value = |flag: &str| {
        args.iter()
            .position(|arg| arg == flag)
            .and_then(|index| args.get(index + 1))
            .and_then(|value| value.parse::<u64>().ok())
    };
    let retries = value("--retry").expect("a retry count");
    let ceiling = value("--retry-max-time").expect("a retry ceiling");
    let attempt = value("--max-time").expect("a per-attempt limit");
    // A release run later met nine 429 answers across the 255 seconds eight
    // retries wait. Exponential backoff from one second waits 2^n - 1 seconds
    // over n retries; they must reach the retry ceiling, less one attempt,
    // rather than stop well short of it.
    assert!(
        (1_u64 << retries) > ceiling - attempt,
        "{retries} retries wait too briefly for a {ceiling}-second ceiling"
    );
    assert!(ceiling >= 300);
    // CI also met a 404 for metadata the CDN served a moment later; curl
    // retries such an answer only with every error retried.
    assert!(
        args.iter().any(|arg| arg == "--retry-all-errors"),
        "{args:?}"
    );
    // curl admits a retry until the ceiling, then still sleeps its backoff,
    // the longest being the last, before an attempt it cuts off: the three
    // together end the call within the deadline every logged command runs
    // under, so the call fails on its own terms rather than being killed.
    let last_backoff = 1_u64 << (retries - 1);
    assert!(
        ceiling + last_backoff + attempt <= super::super::process::DEADLINE.as_secs(),
        "{ceiling} + {last_backoff} + {attempt} seconds"
    );
    assert!(value("--connect-timeout").is_some_and(|connect| connect <= attempt));
}

/// The newest release of any major version.
fn newest_release(metadata: &str) -> Result<String, String> {
    newest_release_of(metadata, None)
}

fn metadata(versions: &[&str]) -> String {
    let listed = versions.iter().fold(String::new(), |mut listed, version| {
        listed.push_str("<version>");
        listed.push_str(version);
        listed.push_str("</version>");
        listed
    });
    format!(
        "<metadata><versioning><release>{}</release><versions>{listed}</versions></versioning></metadata>",
        versions.last().copied().unwrap_or_default()
    )
}

#[test]
fn the_newest_release_skips_every_pre_release_form() {
    // Maven Central's own `release` element names 4.0.0-rc-7 for Maven, a
    // release candidate; the harness must take the highest stable version.
    let maven = metadata(&[
        "3.9.12",
        "3.10.0-rc-1",
        "3.10.2",
        "4.0.0-alpha-2",
        "4.0.0-rc-7",
    ]);
    assert_eq!(newest_release(&maven).as_deref(), Ok("3.10.2"));
    // DSS marks candidates with a dotted `RC` part.
    let dss = metadata(&["6.4", "6.5.RC1", "6.5", "6.5.1", "6.6.RC1"]);
    assert_eq!(newest_release(&dss).as_deref(), Ok("6.5.1"));
}

#[test]
fn versions_compare_by_number_not_by_text() {
    // As text "6.10" sorts before "6.9" and "6.5" after "6.10.1".
    let listed = metadata(&["6.9", "6.10", "6.5.1", "6.10.1", "6.5"]);
    assert_eq!(newest_release(&listed).as_deref(), Ok("6.10.1"));
}

#[test]
fn the_maven_build_takes_the_newest_maven_3_release() {
    // The DSS build runs on the current Maven 3 distribution; a stable Maven
    // 4 listed beside it is another line, not a newer Maven 3.
    let maven = metadata(&["3.9.11", "3.9.12", "4.0.0", "4.0.1", "4.1.0-rc-1"]);
    assert_eq!(newest_release_of(&maven, Some(3)).as_deref(), Ok("3.9.12"));
    assert_eq!(newest_release_of(&maven, None).as_deref(), Ok("4.0.1"));
    assert!(newest_release_of(&metadata(&["4.0.0"]), Some(3)).is_err());
}

#[test]
fn metadata_without_a_release_is_refused() {
    let candidates = metadata(&["4.0.0-rc-1", "4.0.0-rc-2"]);
    assert_eq!(
        newest_release(&candidates),
        Err("Maven metadata lists no release".to_owned())
    );
    assert!(newest_release("<html>Not Found</html>").is_err());
}
