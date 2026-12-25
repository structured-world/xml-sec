use super::{
    Failure, Origin, Release, curl, fetch, from_either_origin, newest_release_of, probe_maven,
    transfer, unpack_arguments,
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
    // origin once came in a settings file of ours, which replaced the
    // installation's settings and took precedence over a user's mirror of
    // every repository: it is the project's own repository address instead,
    // which any mirror configured for `central` or `*` still replaces.
    let corpus = crate::xades::Corpus::from_env();
    for origin in [Origin::Central, Origin::Mirror] {
        let release = Release {
            origin,
            dss: "6.5.2".into(),
            maven: "3.9.9".into(),
            slf4j: "2.0.17".into(),
            dependency_plugin: "3.9.0".into(),
        };
        let command = probe_maven(&corpus, &release);
        let address = format!("-Dcentral.url={}", origin.base());
        assert!(
            command.iter().any(|arg| *arg == *address),
            "{origin:?}: {command:?}"
        );
        for settings in ["-s", "--settings", "-gs", "--global-settings"] {
            assert!(!command.iter().any(|arg| arg == settings), "{command:?}");
        }
    }
    let text = std::fs::read_to_string(corpus.package().join("dss/pom.xml"))?;
    let document = crate::xades::xml::parse(&text, "Maven project")?;
    for list in ["repository", "pluginRepository"] {
        let declared: Vec<_> = crate::xades::xml::below(document.root_element(), list, None)
            .map(|repository| {
                ["id", "url"].map(|name| crate::xades::xml::text_at(repository, &[name]))
            })
            .collect();
        let expected = ["central", "${central.url}"].map(|value| Some(value.to_owned()));
        assert_eq!(declared, [expected], "{list}");
    }
    Ok(())
}

/// The outcome of one real `curl` attempt into `output` against a local
/// server that answers one request with `response`.
fn attempt(
    directory: &std::path::Path,
    response: &'static str,
    output: &std::path::Path,
) -> Result<Result<(), Failure>, Box<dyn std::error::Error>> {
    attempts(directory, response, output, "0")
}

/// As [`attempt`], with up to `retries` more attempts, which find the server
/// gone.
fn attempts(
    directory: &std::path::Path,
    response: &'static str,
    output: &std::path::Path,
    retries: &str,
) -> Result<Result<(), Failure>, Box<dyn std::error::Error>> {
    use std::io::{BufRead as _, Write as _};
    let server = std::net::TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}/artifact", server.local_addr()?);
    // A curl that did not start never connects: the wait for it is bounded, so
    // the test fails then instead of hanging.
    let patience = std::time::Duration::from_secs(10);
    server.set_nonblocking(true)?;
    let answer = std::thread::spawn(move || -> std::io::Result<()> {
        let started = std::time::Instant::now();
        let mut stream = loop {
            match server.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && started.elapsed() < patience =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(patience))?;
        let request = std::io::BufReader::new(stream.try_clone()?);
        for line in request.lines() {
            if line?.is_empty() {
                break;
            }
        }
        stream.write_all(response.as_bytes())
    });
    let corpus = crate::xades::Corpus::from_env();
    let mut command = curl(&url, retries, "0", output);
    // A proxy of the person running the tests has no way to this server.
    command.extend(["--noproxy".into(), "*".into()]);
    let outcome = transfer(&corpus, &command, &directory.join("log"));
    answer
        .join()
        .map_err(|_| "the server panicked")?
        .map_err(|error| format!("the server met no request: {error}; curl: {outcome:?}"))?;
    Ok(outcome)
}

#[test]
fn a_download_central_refuses_or_breaks_off_goes_to_the_mirror()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    for response in [
        "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ncut",
        "",
        // Answers that are not valid HTTP.
        "HTTP/1.1 200 OK\r\nContent-Length: none\r\nConnection: close\r\n\r\nbody",
        "not an HTTP answer\r\n\r\n",
    ] {
        let outcome = attempt(directory.path(), response, &directory.path().join("out"))?;
        assert!(
            matches!(outcome, Err(Failure::Transfer(_))),
            "{response:?}: {outcome:?}"
        );
    }
    // Nothing listens on a port whose listener is gone.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let mut command = curl(
        &format!("http://{closed}/artifact"),
        "0",
        "0",
        &directory.path().join("out"),
    );
    command.extend(["--noproxy".into(), "*".into()]);
    let corpus = crate::xades::Corpus::from_env();
    let outcome = transfer(&corpus, &command, &directory.path().join("log"));
    assert!(matches!(outcome, Err(Failure::Transfer(_))), "{outcome:?}");
    Ok(())
}

#[test]
fn an_artifact_central_lacks_ends_the_run() -> Result<(), Box<dyn std::error::Error>> {
    // Any failed download once moved the run to the mirror, which could then
    // serve a file Central does not publish.
    let directory = tempfile::tempdir()?;
    for response in [
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ] {
        let outcome = attempt(directory.path(), response, &directory.path().join("out"))?;
        assert!(
            matches!(outcome, Err(Failure::Other(_))),
            "{response:?}: {outcome:?}"
        );
    }
    Ok(())
}

#[test]
fn a_download_that_cannot_be_written_ends_the_run() -> Result<(), Box<dyn std::error::Error>> {
    // A fault of this machine was once reported as a refusal of Maven Central.
    let directory = tempfile::tempdir()?;
    let outcome = attempt(
        directory.path(),
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        &directory.path().join("missing/out"),
    )?;
    assert!(matches!(outcome, Err(Failure::Other(_))), "{outcome:?}");
    Ok(())
}

#[test]
fn the_last_attempt_decides_why_a_download_failed() -> Result<(), Box<dyn std::error::Error>> {
    // The first attempt cannot write its answer, the second is refused: the
    // message of the first once hid that Central was out of reach.
    let directory = tempfile::tempdir()?;
    let outcome = attempts(
        directory.path(),
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        &directory.path().join("missing/out"),
        "1",
    )?;
    let errors = std::fs::read_to_string(directory.path().join("log.stderr"))?;
    assert!(errors.contains("writing output"), "{errors}");
    assert!(
        matches!(outcome, Err(Failure::Transfer(_))),
        "{outcome:?}: {errors}"
    );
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
