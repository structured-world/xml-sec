use super::{Case, Check, cases, check, compare, line_breaks_between_elements, port};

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
    assert!(compare("same-line", "<root/>\n", "<root/>\n").is_ok());
    let error = compare("final-newline", "<root/>\n", "<root/>").expect_err("a difference");
    assert!(
        error.message.contains("line endings or a final newline"),
        "{}",
        error.message
    );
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

/// The line breaks master lays out between elements are left out of the
/// comparison; a line break inside an element's text is not.
#[test]
fn only_line_breaks_between_elements_are_left_out() {
    assert_eq!(
        line_breaks_between_elements("<a>\n<b>x</b>\n\n</a>\n"),
        "<a><b>x</b></a>\n"
    );
    assert_ne!(
        line_breaks_between_elements("<KeyName>test-key-name</KeyName>"),
        line_breaks_between_elements("<KeyName>test-key\n-name</KeyName>")
    );
    // Base64 text keeps its own line breaks.
    assert_eq!(
        line_breaks_between_elements("<V>\nAAAA\nBBBB\n</V>"),
        "<V>\nAAAA\nBBBB\n</V>"
    );
}

/// An encryption is read back by the case reading its result file against
/// either build, with nothing to compare as printed; a signature master lays
/// out differently is read back only against the release, and its output is
/// also compared but for line breaks; against master it is compared as
/// printed.
#[test]
fn random_and_relaid_outputs_are_read_back_by_their_reader() {
    let all = cases(MAKEFILE).expect("cases");
    let read = |reader, printed| Ok(Check::Read { reader, printed });
    assert_eq!(check(&all[4], &all, "master"), read(&all[5], false));
    assert_eq!(check(&all[4], &all, "release"), read(&all[5], false));
    assert_eq!(check(&all[0], &all, "master"), Ok(Check::Oracle));
    assert_eq!(check(&all[0], &all, "release"), read(&all[2], true));
    assert_eq!(check(&all[2], &all, "release"), Ok(Check::Oracle));
    // A case to read back that nothing reads is an error, not a pass.
    let alone = [case("encrypt9", &["x.xml"])];
    assert_eq!(
        check(&alone[0], &alone, "master"),
        Err("no case reads encrypt9-res.xml, which encrypt9 writes".into())
    );
}
