#[cfg(unix)]
use super::Digidoc;
use super::{
    Case, FILES, Finding, Judged, Report, SIGNED, Snapshot, case, compare, parameters, problems,
    report, reverse, verification, verification_problems,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// A `digidoc-tool open` report over `documents` with these diagnostics.
fn output(documents: &[&str], diagnostics: &[&str]) -> String {
    let documents: Vec<String> = documents
        .iter()
        .map(|name| format!("  Document (text/plain): {name} (9 bytes)\n"))
        .collect();
    let documents = documents.concat();
    format!(
        "Container type: application/vnd.etsi.asic-e+zip\nDocuments (1):\n\n{documents}\n\
         Signatures (1):\n  Signature 0 (BES):\n    ID: sig\n    Validation: FAILED (Invalid)\n    \
         Exception:\n{}\n\n    EPES policy: \n    Signing cert: Signer\nContainer is invalid\n",
        diagnostics.join("\n")
    )
}

const UNSIGNED_PROPERTIES: &str =
    "UnsignedProperties block 'UnsignedSignatureProperties' is missing.";
const DIGEST: &str = "xmlSecOpenSSLEvpDigestVerify:obj=sha256:subj=unknown:reason=12 - invalid data data and digest do not match";
const FAILED: &str = "Failed to validate signature";

fn findings(diagnostics: &[&str]) -> Vec<Finding> {
    let report = report(&output(&["contract.txt"], diagnostics), Some(1)).expect("a report");
    report.findings.into_iter().collect()
}

#[test]
fn a_basic_signature_without_other_diagnostics_has_no_finding() {
    // libdigidocpp calls every signature without a timestamp invalid; that
    // alone says nothing about the files.
    assert_eq!(findings(&[UNSIGNED_PROPERTIES]), []);
}

#[test]
fn a_failed_signature_is_attributed_to_its_reference_when_one_failed() {
    // libxmlsec1 reports one failure for either cause; only without a failed
    // Reference is it the SignatureValue.
    assert_eq!(
        findings(&[
            DIGEST,
            "Failed to validate Reference 'contract.txt'",
            FAILED
        ]),
        [Finding::Digest]
    );
    assert_eq!(
        findings(&[
            "xmlSecIORegisterCallbacks:obj=unknown Failed to locate file 'table.csv' in container",
            FAILED,
            "Manifest references and signature references do not match",
        ]),
        [Finding::Member, Finding::Dangling]
    );
    assert_eq!(
        findings(&[
            "xmlSecOpenSSLEvpSignatureVerify:obj=rsa-sha256:subj=unknown:reason=18 - data do not match",
            FAILED
        ]),
        [Finding::Signature]
    );
}

#[test]
fn a_file_reference_libxmlsec1_is_not_allowed_to_read_is_no_signature_failure() {
    // libdigidocpp 4.5.2 leaves libxmlsec1's URI types at their default, and
    // since 1.3.13 that allows only same-document ones: nothing was digested
    // or verified.
    assert_eq!(
        findings(&[
            "xmlSecTransformCtxSetUri:obj=unknown:subj=unknown:reason=26 - invalid URI type: uri=contract.txt",
            FAILED
        ]),
        [Finding::Refused]
    );
}

#[test]
fn a_diagnostic_the_record_does_not_know_is_a_finding() {
    // A certificate or schema problem must not pass for agreement.
    let unknown = "Unable to verify signing certificate";
    assert_eq!(
        findings(&[unknown, UNSIGNED_PROPERTIES]),
        [Finding::Other(unknown.to_owned())]
    );
}

#[test]
fn an_output_without_exactly_one_signature_is_refused() {
    // A container digidoc-tool cannot open prints no signature, and "no
    // finding" would then mean "nothing was checked".
    assert!(report("Failed to parse container\n", Some(1)).is_err());
    let twice = output(&["a.txt"], &[UNSIGNED_PROPERTIES]) + "    Validation: OK\n";
    assert!(report(&twice, Some(1)).is_err());
}

#[test]
fn a_check_that_did_not_finish_is_no_report() {
    // digidoc-tool prints the validation's heading before its diagnostics: a
    // run that ends in between shows no finding, which is what a container
    // without problems shows.
    let finished = output(&["contract.txt"], &[UNSIGNED_PROPERTIES]);
    let (started, _) = finished.split_once("    Exception:").expect("diagnostics");
    for code in [None, Some(0), Some(1)] {
        assert!(report(started, code).is_err(), "{code:?}");
    }
    // Ended by a signal, or with a code its last line contradicts.
    for code in [None, Some(0), Some(2)] {
        assert!(report(&finished, code).is_err(), "{code:?}");
    }
    // A failed validation that names no reason has an unknown one.
    let silent = finished.replace(&format!("    Exception:\n{UNSIGNED_PROPERTIES}\n"), "");
    assert!(!silent.contains("Exception"));
    assert!(report(&silent, Some(1)).is_err());
    // A crash is named as one, not as an output of the wrong form.
    let crashed = report(started, None).expect_err("no report");
    assert!(crashed.starts_with("ended by a signal"), "{crashed}");
    // The same holds for a container it refuses to open.
    let refused = refusal("CRC mismatch for 'contract.txt'");
    assert!(report(&refused, None).is_err());
}

#[test]
fn a_container_digidoc_tool_accepts_has_no_finding() {
    let accepted = output(&["contract.txt"], &[])
        .replace("FAILED (Invalid)\n    Exception:\n\n", "OK\n")
        .replace("Container is invalid", "Container is valid");
    let found = report(&accepted, Some(0)).expect("a report");
    assert_eq!(found, theirs(&["contract.txt"], &[]));
    assert!(report(&accepted, Some(1)).is_err());
}

/// What `digidoc-tool open` prints for a container it refuses because of `cause`.
fn refusal(cause: &str) -> String {
    format!(
        "Version\n  digidoc-tool version: 4.6.0.0\n  libdigidocpp version: 4.6.0.0\n\
         Failed to parse container\n  Exception:\n\
         ASiC_E.cpp:130 code(General) Failed to parse manifest\n\
         ZipSerialize.cpp:748 code(General) {cause}\n"
    )
}

#[test]
fn a_container_refused_for_a_corrupt_file_has_that_finding_alone() {
    // libdigidocpp master checks each file's CRC and opens no container that
    // fails it, so no signature is printed.
    let refused =
        refusal("ZIP entry size, compression boundary or CRC mismatch for 'contract.txt'");
    assert_eq!(
        report(&refused, Some(1)),
        Ok(Report {
            documents: BTreeSet::new(),
            findings: BTreeSet::from([Finding::Corrupt]),
        })
    );
    // Refused for another reason, the container was not compared.
    assert!(report(&refusal("ZIP end record is missing"), Some(1)).is_err());
}

#[test]
fn a_case_may_record_what_an_unreleased_libdigidocpp_reports() {
    // The release digests a file with a wrong CRC and master refuses the
    // container: each is accepted, and nothing else is.
    let damaged = Case {
        unreleased: Some(&[Finding::Corrupt]),
        ..case("d.asice", "ReferenceUnavailable", &[Finding::Digest])
    };
    let ours = ours("ReferenceUnavailable", false, &[]);
    for accepted in [Finding::Digest, Finding::Corrupt] {
        assert_eq!(
            problems(&damaged, &ours, &theirs(&[], &[accepted])),
            Vec::<String>::new()
        );
    }
    assert_eq!(
        problems(&damaged, &ours, &theirs(&["contract.txt"], &[])),
        ["libdigidocpp: {}, {Digest} or {Corrupt} expected"]
    );
}

#[test]
fn documents_keep_names_with_spaces_and_parentheses() {
    let names = ["test file.txt", "a (1).txt", "test%20file.txt"];
    let report = report(&output(&names, &[UNSIGNED_PROPERTIES]), Some(1)).expect("a report");
    assert_eq!(
        report.documents,
        names.iter().map(|name| (*name).to_owned()).collect()
    );
}

#[test]
fn the_trusted_list_directory_is_read_back_whatever_characters_it_has() {
    // `--results` names any directory; markup characters in it must not end
    // the configuration's well-formedness or change the path.
    let lists = "/tmp/a & b <c>/etc/digidocpp/tsl";
    let written = parameters(lists);
    let document = xml_sec::XmlDomDocument::parse(&written).expect("a well-formed file");
    let cache = document
        .descendants()
        .find(|node| node.attribute("name") == Some("tsl.cache"))
        .expect("the parameter");
    assert_eq!(cache.text(), Some(lists));
}

/// digidoc-tool loads the libxmlsec1 it was linked with: a loader path set
/// for another libxmlsec1 build, as CI sets one for its oracle, takes
/// precedence over the linked directory and must not reach the tool.
#[cfg(unix)]
#[test]
fn digidoc_tool_does_not_inherit_the_library_search_path() -> Result<(), Box<dyn std::error::Error>>
{
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir()?;
    let tool = directory.path().join("digidoc-tool");
    std::fs::write(
        &tool,
        "#!/bin/sh\nprintf '%s' \"${LD_LIBRARY_PATH-inherited}\"\n",
    )?;
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755))?;
    let digidoc = Digidoc {
        tool,
        configuration: directory.path().to_owned(),
    };
    let run = digidoc.run(&["version".into()], &directory.path().join("log"))?;
    assert_eq!(String::from_utf8_lossy(&run.stdout), "");
    Ok(())
}

const VALID: Case = case("a.asice", "valid", &[]);

/// An xml-sec report of a container whose `members` all have the same bytes.
fn ours(status: &str, basic: bool, members: &[&str]) -> Value {
    let files: Vec<(&str, &str)> = members.iter().map(|name| (*name, "bytes")).collect();
    holding(status, basic, &files)
}

/// An xml-sec report of a container that holds `files`.
fn holding(status: &str, basic: bool, files: &[(&str, &str)]) -> Value {
    let members: serde_json::Map<String, Value> = files
        .iter()
        .map(|(name, content)| {
            let digest = crate::xades::digest(content.as_bytes());
            ((*name).to_owned(), digest.into())
        })
        .collect();
    json!({ "status": status, "basic": basic, "members": members })
}

fn theirs(documents: &[&str], findings: &[Finding]) -> Report {
    Report {
        documents: documents.iter().map(|name| (*name).to_owned()).collect(),
        findings: findings.iter().cloned().collect(),
    }
}

#[test]
fn an_outcome_other_than_the_recorded_one_is_a_problem_on_either_side() {
    let read = ["contract.txt"];
    assert_eq!(
        problems(&VALID, &ours("valid", true, &read), &theirs(&read, &[])),
        Vec::<String>::new()
    );
    let refused = problems(
        &VALID,
        &ours("SignatureMismatch", false, &read),
        &theirs(&read, &[]),
    );
    assert_eq!(refused.len(), 2, "{refused:?}");
    let level = problems(&VALID, &ours("valid", false, &read), &theirs(&read, &[]));
    assert_eq!(level, ["xml-sec: XAdES-BASELINE-B is false"]);
    let digest = problems(
        &VALID,
        &ours("valid", true, &read),
        &theirs(&read, &[Finding::Digest]),
    );
    assert_eq!(digest, ["libdigidocpp: {Digest}, {} expected"]);
    // A recorded difference that disappeared is one too.
    let unsigned = case("b.asice", "valid", &[Finding::Uncovered]);
    let covered = problems(&unsigned, &ours("valid", true, &read), &theirs(&read, &[]));
    assert_eq!(covered, ["libdigidocpp: {}, {Uncovered} expected"]);
}

#[test]
fn a_file_other_than_the_one_xml_sec_judged_is_no_snapshot() -> Result<(), String> {
    // The two reports would otherwise be about different containers of one name.
    let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
    let path = directory.path().join("a.asice");
    std::fs::write(&path, b"judged").map_err(|error| error.to_string())?;
    let ours = json!({ "sha256": crate::xades::digest(b"judged") });
    assert_eq!(Snapshot::judged(&path, &ours)?.bytes, b"judged");
    std::fs::write(&path, b"another").map_err(|error| error.to_string())?;
    let Err(error) = Snapshot::judged(&path, &ours) else {
        return Err("another file was accepted".into());
    };
    assert!(error.contains("xml-sec judged"), "{error}");
    // A verdict that names no bytes is about none.
    assert!(Snapshot::judged(&path, &json!({})).is_err());
    Ok(())
}

#[test]
fn a_container_without_a_usable_report_does_not_end_the_comparison() {
    // The first copy changes during its run and the second run fails: each is
    // a problem of its own container, and the third is still compared.
    let cases = ["a.asice", "b.asice", "c.asice"].map(|name| case(name, "valid", &[]));
    let ours = ours("valid", true, &["contract.txt"]);
    let judged: Vec<Judged<'_>> = cases
        .iter()
        .map(|case| Judged {
            case,
            ours: &ours,
            snapshot: Snapshot {
                bytes: b"judged".to_vec(),
                sha256: crate::xades::digest(b"judged"),
            },
        })
        .collect();
    let compared = compare(&judged, |container, path| {
        match container {
            "a.asice" => crate::xades::write(path, b"changed")?,
            "b.asice" => return Err("ended by a signal".to_owned()),
            _ => {}
        }
        Ok(theirs(&["contract.txt"], &[]))
    });
    let problems: Vec<&[String]> = compared.iter().map(|one| &one.problems[..]).collect();
    assert_eq!(
        problems,
        [
            &["no libdigidocpp report: a.asice changed while libdigidocpp read it".to_owned()][..],
            &["no libdigidocpp report: ended by a signal".to_owned()],
            &[],
        ]
    );
    // No finding is recorded for a report that does not count.
    assert_eq!(compared[0].entry["libdigidocpp"]["findings"], Value::Null);
    assert_eq!(compared[2].entry["libdigidocpp"]["findings"], "{}");
}

#[test]
fn the_report_of_a_signed_container_is_about_the_bytes_recorded() -> Result<(), String> {
    // A tool that rewrites the container while it reports on it would leave a
    // report of one container beside the digest of another.
    let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
    let path = directory.path().join(SIGNED);
    let create = |container: &std::path::Path| crate::xades::write(container, b"signed");
    let accepted = || theirs(&FILES.map(|(name, _)| name), &[]);
    let digest = crate::xades::digest(b"signed");

    let unchanged = reverse(&path, create, |_| Ok(accepted()));
    assert_eq!(unchanged.problems, Vec::<String>::new());
    assert_eq!(unchanged.entry["sha256"], digest);

    let rewritten = reverse(&path, create, |container| {
        crate::xades::write(container, b"another")?;
        Ok(accepted())
    });
    assert_eq!(
        rewritten.problems,
        ["digidoc.asice changed while libdigidocpp read it"]
    );
    assert_eq!(rewritten.entry["sha256"], digest);
    // The file handed on for xml-sec's verdict is the one recorded, also when
    // the tool rewrote it after it was read.
    let replaced = reverse(&path, create, |_| {
        crate::xades::write(&path, b"another")?;
        Ok(accepted())
    });
    assert_eq!(replaced.problems, Vec::<String>::new());
    assert_eq!(replaced.entry["sha256"], digest);
    assert_eq!(crate::xades::read(&path)?, b"signed");

    let refused = reverse(&path, create, |_| Ok(theirs(&[], &[Finding::Corrupt])));
    assert_eq!(refused.problems.len(), 1, "{:?}", refused.problems);
    assert!(refused.problems[0].contains("Corrupt"));
    // Nothing signed: the failure is recorded, and no digest is.
    let unsigned = reverse(
        &path,
        |_| Err("no container".to_owned()),
        |_| Ok(accepted()),
    );
    assert_eq!(unsigned.problems, ["no container"]);
    assert_eq!(unsigned.entry["sha256"], Value::Null);
    Ok(())
}

#[test]
fn libdigidocpp_opens_the_judged_bytes_whatever_became_of_the_file() -> Result<(), String> {
    // Its build runs between xml-sec's verdict and its own, and can rewrite
    // the container on disk.
    let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
    let path = directory.path().join("a.asice");
    std::fs::write(&path, b"judged").map_err(|error| error.to_string())?;
    let ours = json!({ "sha256": crate::xades::digest(b"judged") });
    let snapshot = Snapshot::judged(&path, &ours)?;
    std::fs::write(&path, b"rewritten").map_err(|error| error.to_string())?;
    let opened = snapshot.opened("a.asice", |copy| {
        assert!(copy.ends_with("a.asice"));
        crate::xades::read(copy)
    })?;
    assert_eq!(opened, b"judged");
    // A copy that changed during the run may have been read before or after.
    let error = snapshot.opened("a.asice", |copy| crate::xades::write(copy, b"swapped"));
    assert_eq!(
        error,
        Err("a.asice changed while libdigidocpp read it".to_owned())
    );
    Ok(())
}

#[test]
fn a_container_libdigidocpp_signed_must_cover_exactly_the_files_given_to_it() {
    assert_eq!(
        verification_problems(&holding("valid", true, &FILES)),
        Vec::<String>::new()
    );
    let missed = verification_problems(&holding("valid", true, &FILES[..2]));
    assert_eq!(missed.len(), 1, "{missed:?}");
    assert!(missed[0].contains("were signed"), "{missed:?}");
    // A valid signature over other bytes under a given name is not over the
    // file that was given.
    let mut files = FILES;
    files[1].1 = "other bytes";
    let changed = verification_problems(&holding("valid", true, &files));
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert!(changed[0].contains("were signed"), "{changed:?}");
    let forged = verification_problems(&ours("SignatureMismatch", false, &[]));
    assert_eq!(forged.len(), 3, "{forged:?}");
}

#[test]
fn a_verification_without_a_verdict_is_summarized_with_its_reason() -> Result<(), String> {
    // The summary is what a failed job uploads: it must say which container
    // was given and why there is no verdict on it.
    let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
    let path = directory.path().join(SIGNED);
    let missing = verification(&path, || Ok(holding("valid", true, &FILES)));
    assert_eq!(missing.problems.len(), 1, "{:?}", missing.problems);
    assert_eq!(missing.entry["sha256"], Value::Null);

    crate::xades::write(&path, b"signed")?;
    let digest = crate::xades::digest(b"signed");
    let failed = verification(&path, || Err("the probe crashed".to_owned()));
    let expected = "no xml-sec verdict: the probe crashed";
    assert_eq!(failed.problems, [expected]);
    assert_eq!(
        failed.entry,
        json!({
            "container": path.display().to_string(),
            "sha256": digest,
            "xml-sec": null,
            "problems": [expected],
        })
    );
    Ok(())
}

#[test]
fn a_verdict_on_other_bytes_than_the_summary_names_is_a_problem() -> Result<(), String> {
    // The probe is built after the container was read and reads it again: a
    // file replaced in between would leave its verdict beside another digest.
    let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
    let path = directory.path().join(SIGNED);
    crate::xades::write(&path, b"signed")?;
    let valid = || {
        let mut ours = holding("valid", true, &FILES);
        ours["sha256"] = crate::xades::digest(&crate::xades::read(&path)?).into();
        Ok(ours)
    };
    let accepted = verification(&path, valid);
    assert_eq!(accepted.problems, Vec::<String>::new());
    assert_eq!(
        accepted.entry["sha256"],
        accepted.entry["xml-sec"]["sha256"]
    );
    let replaced = verification(&path, || {
        crate::xades::write(&path, b"another")?;
        valid()
    });
    assert_eq!(replaced.problems.len(), 1, "{:?}", replaced.problems);
    assert!(
        replaced.problems[0].contains("xml-sec judged"),
        "{:?}",
        replaced.problems
    );
    Ok(())
}

#[test]
fn an_accepted_container_must_have_every_file_read() {
    let missed = problems(
        &VALID,
        &ours("valid", true, &["contract.txt"]),
        &theirs(&["contract.txt", "table.csv"], &[]),
    );
    assert_eq!(missed.len(), 1, "{missed:?}");
    assert!(missed[0].contains("table.csv"), "{missed:?}");
}
