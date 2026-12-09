use super::*;

const IDENTITY: &str = "<xsl:stylesheet version=\"1.0\" \
     xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">\
     <xsl:output method=\"xml\" omit-xml-declaration=\"yes\"/>\
     <xsl:template match=\"/\"><out><xsl:value-of select=\"/in/@v\"/></out></xsl:template>\
     </xsl:stylesheet>";

fn chain() -> [Transform; 1] {
    [Transform::Xslt(
        XsltStylesheet::new(IDENTITY).expect("a stylesheet"),
    )]
}

// The klass runs the core's XSLT transform under the library policy: the
// input octets are the source document.
#[test]
fn the_library_policy_runs_a_stylesheet_over_the_input() {
    let policy = crate::ffi::policy::verification().expect("the library policy compiles");
    let output = run(&chain(), b"<in v=\"42\"/>", &*policy).expect("the transform runs");
    assert_eq!(String::from_utf8(output).expect("UTF-8"), "<out>42</out>\n");
}

// A policy whose transform admission leaves XSLT out refuses the transform
// with its typed violation, not as an engine failure.
#[test]
fn a_policy_without_xslt_refuses_it_with_the_typed_violation() {
    let mut policy =
        (*crate::ffi::policy::verification().expect("the library policy compiles")).clone();
    let admitted: std::collections::BTreeSet<String> =
        xml_sec::xmldsig::transforms::implemented_transform_uris()
            .filter(|uri| !uri.contains("xslt"))
            .map(str::to_owned)
            .collect();
    policy.transforms.allowed_algorithms = Some(admitted);
    let error = run(&chain(), b"<in v=\"1\"/>", &policy).expect_err("XSLT is refused");
    assert!(
        matches!(error, TransformError::Policy(_)),
        "a typed policy violation, got {error:?}"
    );
}

// Only a forbidding check matches what the core does; allow and a caller's
// function would let a stylesheet reach a resource, and an option left unset
// keeps the library's forbidden check.
#[test]
fn only_forbidding_checks_are_taken() {
    unsafe extern "C" fn custom(
        _: *mut std::ffi::c_void,
        _: *mut std::ffi::c_void,
        _: *const c_char,
    ) -> c_int {
        1
    }
    let mut requested = SecurityPrefs::default();
    assert_eq!(widening(&requested), []);
    requested = SecurityPrefs::forbid_all();
    assert_eq!(widening(&requested), []);
    requested.set(SecurityOption::ReadNetwork, Some(SecurityCheck::Allow));
    requested.set(
        SecurityOption::WriteFile,
        Some(SecurityCheck::Custom(custom)),
    );
    requested.set(SecurityOption::ReadFile, None);
    assert_eq!(
        widening(&requested),
        [SecurityOption::WriteFile, SecurityOption::ReadNetwork]
    );
}
