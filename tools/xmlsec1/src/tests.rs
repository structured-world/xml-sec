use std::io;

use super::*;

struct FlushFailure {
    bytes: Vec<u8>,
}

impl Write for FlushFailure {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed output"))
    }
}

#[test]
fn reports_stdout_flush_failures_as_process_failures() {
    // A successful command is not successful at the process boundary until
    // its buffered output has reached the sink.
    let mut stdout = FlushFailure { bytes: Vec::new() };
    let mut stderr = Vec::new();

    let status = run(
        [OsString::from("xmlsec1"), OsString::from("version")],
        &mut stdout,
        &mut stderr,
    );

    assert_eq!(status, ExitCode::FAILURE);
    assert!(String::from_utf8(stderr).unwrap().contains("closed output"));
}

#[test]
fn an_unknown_or_missing_command_fails_after_printing_usage() {
    // libxmlsec1 reports an unknown or missing command on stderr, prints its
    // usage on stdout and exits 1 (apps/xmlsec.c, main).
    let mut usage = Vec::new();
    let help = run(
        [OsString::from("xmlsec1"), OsString::from("help")],
        &mut usage,
        &mut Vec::new(),
    );
    assert_eq!(help, ExitCode::SUCCESS);
    for args in [&["xmlsec1", "sign-tmpl"][..], &["xmlsec1"][..]] {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let status = run(args.iter().map(OsString::from), &mut stdout, &mut stderr);
        assert_eq!(status, ExitCode::FAILURE, "{args:?}");
        assert_eq!(stdout, usage, "{args:?}");
        assert!(String::from_utf8(stderr).unwrap().starts_with("Error: "));
    }
}
