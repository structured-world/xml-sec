use super::{CASES, Check, compare, port};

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

/// Every decryption a case relies on is itself one of the examples built.
#[test]
fn every_case_names_built_programs() {
    let programs: Vec<&str> = CASES.iter().map(|case| case.program).collect();
    for case in CASES {
        if let Check::Decrypted { decrypt, .. } = case.check {
            assert!(programs.contains(&decrypt), "{decrypt} is built");
        }
    }
}
