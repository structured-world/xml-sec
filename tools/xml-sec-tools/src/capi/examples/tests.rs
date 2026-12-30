use super::{Case, Check, Outcome, cases, check, compare, port, refusal};
use std::process::ExitStatus;

/// The port renames each libxml2 tree call and each file read to the call
/// of the library or of `port.h` with the same parameters, and puts
/// `port.h` in place of the libxml2 headers.
#[test]
fn tree_calls_and_file_reads_are_renamed() {
    let source = "#include <stdio.h>\n\
                  #include <libxml/tree.h>\n\
                  #include <libxml/parser.h>\n\
                  #include <xmlsec/xmlsec.h>\n\
                  doc = xmlReadFile(file, NULL, XML_PARSE_NONET);\n\
                  root = xmlDocGetRootElement(doc);\n\
                  key = xmlSecCryptoAppKeyLoadEx(name, t, f, NULL, NULL, NULL);\n\
                  xmlDocDump(stdout, doc);\n\
                  xmlFreeDoc(doc);\n";
    assert_eq!(
        port(source).expect("ported"),
        "#include <stdio.h>\n\
         #include <port.h>\n\
         #include <xmlsec/xmlsec.h>\n\
         doc = portReadFile(file, NULL, XML_PARSE_NONET);\n\
         root = xsDocGetRootElement(doc);\n\
         key = portCryptoAppKeyLoadEx(name, t, f, NULL, NULL, NULL);\n\
         portDocDump(stdout, doc);\n\
         xsFreeDoc(doc);\n"
    );
}

/// libxslt's headers become the library's XSLT header, its security
/// preference calls ours, and its cleanup, which the library has no state
/// for, is left out.
#[test]
fn libxslt_calls_take_the_librarys_and_its_cleanup_is_dropped() {
    let source = "#include <libxml/tree.h>\n\
                  #include <libxslt/xslt.h>\n\
                  #include <libxslt/security.h>\n\
                  p = xsltNewSecurityPrefs();\n\
                  xsltSetSecurityPrefs(p, XSLT_SECPREF_READ_FILE, xsltSecurityForbid);\n\
                  xsltSetDefaultSecurityPrefs(p);\n\
                  xsltFreeSecurityPrefs(p);\n\
                  \x20   xsltCleanupGlobals();\n";
    assert_eq!(
        port(source).expect("ported"),
        "#include <port.h>\n\
         #include <xs_xslt.h>\n\
         p = xsNewSecurityPrefs();\n\
         xsSetSecurityPrefs(p, XSLT_SECPREF_READ_FILE, xsSecurityForbid);\n\
         xsSetDefaultSecurityPrefs(p);\n\
         xsFreeSecurityPrefs(p);\n"
    );
    assert!(
        port("#include <libxml/tree.h>\nif (x) xsltCleanupGlobals();\n").is_err(),
        "a cleanup that is not its own statement line is not dropped silently"
    );
}

/// Master's private headers hold structures the library declares publicly, so
/// an include of one is left out; the public headers stay.
#[test]
fn private_headers_are_left_out() {
    let source = "#include <libxml/tree.h>\n\
                  #include <xmlsec/keysmngr.h>\n\
                  #include <xmlsec/private/keymngr.h>\n";
    assert_eq!(
        port(source).expect("ported"),
        "#include <port.h>\n#include <xmlsec/keysmngr.h>\n"
    );
}

/// Only whole identifiers are renamed: a longer name that contains one is
/// another function.
#[test]
fn a_longer_identifier_is_not_renamed() {
    let source = "#include <libxml/tree.h>\nmy_xmlFreeDoc(d); xmlFreeDocument(d); xmlSecKeyReadBinaryFileX();\n";
    assert_eq!(
        port(source).expect("ported"),
        "#include <port.h>\nmy_xmlFreeDoc(d); xmlFreeDocument(d); xmlSecKeyReadBinaryFileX();\n"
    );
}

/// A field read of a variable declared `xmlNodePtr` goes through its
/// accessor. A write has no accessor and stays, so the build fails on it;
/// a field of another structure, such as libxmlsec1's public transform
/// layout, is not a tree node field.
#[test]
fn a_node_field_read_takes_its_accessor_and_a_write_stays() {
    let source = "#include <libxml/tree.h>\n\
                  xmlNodePtr node = NULL;\n\
                  xmlSecTransformPtr transform = NULL;\n\
                  f(node->next, node->name);\n\
                  if (node->type == 1) {}\n\
                  node->next = other;\n\
                  transform = transform->next;\n";
    assert_eq!(
        port(source).expect("ported"),
        "#include <port.h>\n\
         xmlNodePtr node = NULL;\n\
         xmlSecTransformPtr transform = NULL;\n\
         f(xsNodeGetNext(node), xsNodeName(node));\n\
         if (xsNodeGetType(node) == 1) {}\n\
         node->next = other;\n\
         transform = transform->next;\n"
    );
}

/// libxml2's setup statements are left out where each is its own line; one
/// in any other form is refused rather than half removed.
#[test]
fn setup_calls_are_left_out_only_as_their_own_statements() {
    let source = "#include <libxml/parser.h>\n    xmlInitParser();\n    LIBXML_TEST_VERSION\n    run();\n    xmlCleanupParser();\n";
    assert_eq!(
        port(source).expect("ported"),
        "#include <port.h>\n    run();\n"
    );
    let inline = "#include <libxml/parser.h>\nif (ready) xmlInitParser();\n";
    assert_eq!(
        port(inline),
        Err("xmlInitParser is not a statement of its own line".into())
    );
}

/// A source without a libxml2 header is no libxmlsec1 example to port.
#[test]
fn a_program_without_libxml2_is_refused() {
    assert_eq!(
        port("#include <xmlsec/xmlsec.h>\nint main(void) { return 0; }\n"),
        Err("the program includes no libxml2 header".into())
    );
}

/// Outputs agree only when equal to the byte: a missing final newline is a
/// difference even though every line reads the same.
#[test]
fn outputs_differing_only_in_a_final_newline_do_not_agree() {
    let printed = |text: &str| Outcome::Printed(text.to_owned());
    assert!(compare("same-line", &printed("<root/>\n"), &printed("<root/>\n")).is_ok());
    let error = compare("final-newline", &printed("<root/>\n"), &printed("<root/>"))
        .expect_err("a difference");
    assert!(
        error.message.contains("line endings or a final newline"),
        "{}",
        error.message
    );
}

/// The status of a program that exited with `code`.
fn exited(code: u8) -> ExitStatus {
    #[cfg(unix)]
    return std::os::unix::process::ExitStatusExt::from_raw(i32::from(code) << 8);
    #[cfg(windows)]
    return std::os::windows::process::ExitStatusExt::from_raw(u32::from(code));
}

/// What a library that found the disabled transform `name` at `place` reports.
fn report(place: &str, name: &str) -> String {
    format!(
        "func=xmlSecTransformNodeRead:file={place}:obj={name}:subj=unknown:error=35:transform is disabled:href=urn:{name}\n\
         func=xmlSecDSigCtxSign:file={place}:obj=unknown:subj=unknown:error=1:xmlsec library function failed: \n\
         Error: signature failed\n"
    )
}

/// An example that reports a disabled transform and then crashes, or exits
/// with another code than the oracle's, did not refuse as the oracle did.
#[test]
fn a_crash_after_the_report_is_no_refusal() {
    let text = report("transforms.c:line=1", "rsa-sha1");
    let refused = refusal(exited(1), &text).expect("a refusal");
    let other = refusal(exited(3), &text).expect("a refusal");
    assert!(compare("code", &refused, &other).is_err());
    assert_eq!(refusal(exited(0), &text), None);
    // SIGSEGV; Windows reports a crash as an exit code, compared above.
    #[cfg(unix)]
    assert_eq!(
        refusal(std::os::unix::process::ExitStatusExt::from_raw(11), &text),
        None
    );
}

/// Two failures agree only over the same disabled transforms, wherever in its
/// own source each library found them; a failure for another reason is none.
#[test]
fn refusals_agree_over_the_same_disabled_transform() {
    let refused =
        |place: &str, name: &str| refusal(exited(1), &report(place, name)).expect("a refusal");
    let theirs = refused("transforms.c:line=1", "rsa-sha1");
    assert!(compare("same", &theirs, &refused("ctx.rs:line=2", "rsa-sha1")).is_ok());
    assert!(compare("other", &theirs, &refused("ctx.rs:line=2", "sha1")).is_err());
    assert!(
        compare(
            "printed",
            &theirs,
            &Outcome::Printed("<root/>\n".to_owned())
        )
        .is_err()
    );
    assert_eq!(refusal(exited(1), "Error: signature failed\n"), None);
}

/// The shape of the donor's Makefile: targets, their recipe lines, a quoted
/// argument, and recipe lines outside the `check-*` targets.
const MAKEFILE: &str = "all: $(PROGRAMS)\n\
                        %: %.c\n\
                        \t$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)\n\
                        \n\
                        # Do not redirect output\n\
                        check-sign: $(PROGRAMS_SIGN)\n\
                        \t./sign2    sign2-doc.xml     rsakey.pem test-key-name\n\
                        \t./sign4    sign4-doc.xml \"data\" rsakey.pem rsacert.pem\n\
                        \n\
                        check-verify: check-sign $(PROGRAMS_VERIFY)\n\
                        \t./verify1  sign2-res.xml     rsapub.pem test-key-name\n\
                        \t./verify4  sign4-res.xml \"data\" ca2cert.pem cacert.pem\n\
                        check-enc: $(PROGRAMS_ENC)\n\
                        \t./encrypt1 encrypt1-tmpl.xml deskey.bin\n\
                        check-dec: check-enc $(PROGRAMS_DEC)\n\
                        \t./decrypt1 encrypt1-res.xml  deskey.bin\n";

fn case(program: &str, args: &[&str]) -> Case {
    Case {
        program: program.to_owned(),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
    }
}

/// The cases are the recipe lines of the `check-*` targets, in order, with
/// quotes taken off; a build recipe is not a case. The key file is the one
/// the checked-out Makefile names, which differs between builds.
#[test]
fn cases_are_the_check_recipes_of_the_makefile() {
    assert_eq!(
        cases(MAKEFILE).expect("cases"),
        [
            case("sign2", &["sign2-doc.xml", "rsakey.pem", "test-key-name"]),
            case(
                "sign4",
                &["sign4-doc.xml", "data", "rsakey.pem", "rsacert.pem"]
            ),
            case("verify1", &["sign2-res.xml", "rsapub.pem", "test-key-name"]),
            case(
                "verify4",
                &["sign4-res.xml", "data", "ca2cert.pem", "cacert.pem"]
            ),
            case("encrypt1", &["encrypt1-tmpl.xml", "deskey.bin"]),
            case("decrypt1", &["encrypt1-res.xml", "deskey.bin"]),
        ]
    );
    assert_eq!(
        cases("all:\n\tmake\n"),
        Err("the examples' Makefile has no check recipe".into())
    );
}

/// An encryption's random output is read back by the case reading its result
/// file; every other output is compared as printed.
#[test]
fn random_outputs_are_read_back_by_their_reader() {
    let all = cases(MAKEFILE).expect("cases");
    assert_eq!(check(&all[4], &all), Ok(Check::Read { reader: &all[5] }));
    assert_eq!(check(&all[0], &all), Ok(Check::Oracle));
    assert_eq!(check(&all[2], &all), Ok(Check::Oracle));
    // A case to read back that nothing reads is an error, not a pass.
    let alone = [case("encrypt9", &["x.xml"])];
    assert_eq!(
        check(&alone[0], &alone),
        Err("no case reads encrypt9-res.xml, which encrypt9 writes".into())
    );
}
