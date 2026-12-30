#![expect(
    clippy::expect_used,
    reason = "the resources these tests decode are valid; an unexpected outcome is the test's failure"
)]

use super::{decode_resource, resolve_uri_reference};

#[test]
fn a_reference_keeping_a_relative_bases_path_gets_its_normal_form() {
    // A query-only, fragment-only or empty reference keeps the base's path
    // (RFC 3986 section 5.2.2), and a relative-path reference merges with
    // it; under a relative base with dot segments every form names the
    // resource by one normal path, so a source finds it under one key.
    let base = Some("dir/../main.xml");
    assert_eq!(resolve_uri_reference(base, "other.xml"), "other.xml");
    assert_eq!(resolve_uri_reference(base, "?q"), "main.xml?q");
    assert_eq!(resolve_uri_reference(base, "#f"), "main.xml#f");
    assert_eq!(resolve_uri_reference(base, ""), "main.xml");
    // The base's query is replaced by a query-only reference and kept by a
    // fragment-only one.
    let base = Some("dir/../main.xml?old#gone");
    assert_eq!(resolve_uri_reference(base, "?new"), "main.xml?new");
    assert_eq!(resolve_uri_reference(base, "#f"), "main.xml?old#f");
}

#[test]
fn default_denials_preserve_the_policy_error_category() {
    // Missing capabilities are not missing resources: neither fallback nor transport retry
    // may reinterpret the default denial, irrespective of request or retained provenance.
    use super::{
        AccessDenialReason, NoResolver, ResolvePurpose, ResolveRequest, Resolver, ResourceAccess,
        ResourceIdentity,
    };
    let request = ResolveRequest::new("resource.xml", None, ResolvePurpose::Document);
    let identity = ResourceIdentity("immutable-resource".into());
    for access in [
        ResourceAccess::Request(request),
        ResourceAccess::Retained {
            request,
            identity: &identity,
        },
        ResourceAccess::Dependency(&identity),
    ] {
        let error = NoResolver
            .authorize(access)
            .expect_err("default resolver denies every capability");
        assert_eq!(error.kind(), crate::ErrorKind::Policy);
        assert!(matches!(
            error,
            crate::Error::ResourceAccessDenied {
                reason: AccessDenialReason::NotGranted,
                ..
            }
        ));
        assert!(matches!(
            access.denied(AccessDenialReason::Expired),
            crate::Error::ResourceAccessDenied {
                reason: AccessDenialReason::Expired,
                ..
            }
        ));
    }
    assert_eq!(
        NoResolver
            .resolve(request)
            .expect_err("direct acquisition is also denied")
            .kind(),
        crate::ErrorKind::Policy
    );
}

#[test]
fn path_like_resolution_preserves_root_absolute_references() {
    // URL joining and filesystem-like fallback both preserve an absolute target.
    assert_eq!(
        resolve_uri_reference(Some("tmp/styles/main.xsl"), "/shared/base.xsl"),
        "/shared/base.xsl"
    );
}

#[test]
fn a_root_relative_path_its_dot_segments_double_slash_stays_a_path() {
    // `/parts/..//notes.xml` loses `parts/..` and starts with two slashes,
    // which would read as an authority (RFC 3986 section 3.3): the path keeps
    // a `/.` before them, so a base made of it resolves `next.xml` beside
    // `notes.xml`, not under a host `notes.xml`. A network path keeps its
    // authority as written.
    assert_eq!(
        resolve_uri_reference(None, "/parts/..//notes.xml"),
        "/.//notes.xml"
    );
    assert_eq!(
        resolve_uri_reference(Some("/parts/..//notes.xml"), "next.xml"),
        "/.//next.xml"
    );
    assert_eq!(
        resolve_uri_reference(Some("/styles/main.xsl"), "/parts/..//notes.xml"),
        "/.//notes.xml"
    );
    assert_eq!(
        resolve_uri_reference(None, "//example.test/a/../b.xml"),
        "//example.test/b.xml"
    );
}

#[test]
fn path_like_resolution_removes_dot_segments() {
    // RFC 3986 section 5.2.4: a parent-relative reference names the same resource as a direct
    // one, so a source keyed by the resolved URI finds it under either. A relative base keeps
    // the `..` segments that climb above it, as libxml2's path normalization does.
    assert_eq!(
        resolve_uri_reference(Some("/styles/main.xsl"), "../common.xsl"),
        resolve_uri_reference(Some("/styles/main.xsl"), "/common.xsl"),
    );
    assert_eq!(
        resolve_uri_reference(Some("/styles/"), "./sub/../common.xsl"),
        "/styles/common.xsl"
    );
    assert_eq!(
        resolve_uri_reference(Some("/styles/"), "../../common.xsl"),
        "/common.xsl"
    );
    assert_eq!(
        resolve_uri_reference(Some("/styles/"), "/a/./b/../c.xsl"),
        "/a/c.xsl"
    );
    assert_eq!(
        resolve_uri_reference(Some("styles/main.xsl"), "../../common.xsl"),
        "../common.xsl"
    );
    assert_eq!(
        resolve_uri_reference(Some("styles/main.xsl"), "sub/..?q=../x#../y"),
        "styles/?q=../x#../y"
    );
}

#[test]
fn a_slashless_base_still_removes_dot_segments() {
    // RFC 3986 section 5.2.3: a base path without a slash merges to the
    // reference alone, whose dot segments section 5.2.4 then removes.
    assert_eq!(
        resolve_uri_reference(Some("main.xsl"), "./part.xsl"),
        "part.xsl"
    );
    assert_eq!(
        resolve_uri_reference(Some("main.xsl"), "sub/../part.xsl"),
        "part.xsl"
    );
    // A directory its dot segments emptied stays a directory, "./", and is
    // not read as the empty reference to the document itself, with or
    // without a query or fragment after it.
    assert_eq!(resolve_uri_reference(Some("main.xsl"), "sub/.."), "./");
    assert_eq!(
        resolve_uri_reference(Some("main.xsl"), "sub/..#part"),
        "./#part"
    );
    assert_eq!(resolve_uri_reference(Some("main.xsl"), ""), "main.xsl");
    assert_eq!(
        resolve_uri_reference(Some("main.xsl"), "#part"),
        "main.xsl#part"
    );
    assert_eq!(
        resolve_uri_reference(Some("main.xsl"), "../part.xsl"),
        "../part.xsl"
    );
}

#[test]
fn a_reference_without_a_base_still_removes_dot_segments() {
    // A source keyed by the resolved URI finds a dotted spelling with no base
    // as it does with one (RFC 3986 section 5.2.4); a network path keeps its
    // authority apart from the path.
    assert_eq!(
        resolve_uri_reference(None, "/styles/./part.xsl"),
        "/styles/part.xsl"
    );
    assert_eq!(
        resolve_uri_reference(None, "//server/a/../x.xml"),
        "//server/x.xml"
    );
    assert_eq!(resolve_uri_reference(None, "sub/../part.xsl"), "part.xsl");
    assert_eq!(resolve_uri_reference(None, "#part"), "#part");
}

#[test]
fn a_relative_path_emptied_to_a_slash_stays_relative() {
    // A relative reference whose dot segments leave an empty first segment
    // keeps a leading `./` (RFC 3986 section 4.2): a bare leading slash would
    // make it root-relative, a different resource. A root-relative reference
    // stays one.
    assert_eq!(
        resolve_uri_reference(None, "parts/..//notes.xml"),
        ".//notes.xml"
    );
    assert_eq!(
        resolve_uri_reference(Some("main.xsl"), "parts/..//notes.xml"),
        ".//notes.xml"
    );
    assert_eq!(resolve_uri_reference(None, "/notes.xml"), "/notes.xml");
    assert_eq!(
        resolve_uri_reference(Some("styles/main.xsl"), "/notes.xml"),
        "/notes.xml"
    );
    // The empty segment alone, as a directory, is no root either: what is
    // resolved against it stays relative.
    assert_eq!(resolve_uri_reference(None, ".//."), ".//");
    assert_eq!(
        resolve_uri_reference(Some(&resolve_uri_reference(None, ".//.")), "part.xsl"),
        ".//part.xsl"
    );
    assert_eq!(resolve_uri_reference(None, "/./"), "/");
}

#[test]
fn a_relative_first_segment_with_a_colon_keeps_its_dot() {
    // RFC 3986 section 4.2: a relative path whose first segment holds a colon
    // must start with `./`, or it reads as a scheme and leaves the class of a
    // relative reference.
    assert_eq!(
        resolve_uri_reference(Some("main.xsl"), "./notes:2026.xml"),
        "./notes:2026.xml"
    );
    assert_eq!(
        resolve_uri_reference(Some("main.xsl"), "sub/../notes:2026.xml"),
        "./notes:2026.xml"
    );
    assert_eq!(
        resolve_uri_reference(Some("main.xsl"), "./part.xsl"),
        "part.xsl"
    );
    assert_eq!(
        resolve_uri_reference(Some("main.xsl"), "./sub/a:b.xml"),
        "sub/a:b.xml"
    );
}

#[test]
fn a_network_path_keeps_its_authority() {
    // RFC 3986 sections 5.2.2 and 5.2.4: the authority of a scheme-less base
    // or reference is no path segment; only the path loses its dot segments.
    assert_eq!(
        resolve_uri_reference(Some("styles/main.xsl"), "//server/../common.xsl"),
        "//server/common.xsl"
    );
    assert_eq!(
        resolve_uri_reference(Some("//catalog.example/parts/"), "/names.xml"),
        "//catalog.example/names.xml"
    );
    assert_eq!(
        resolve_uri_reference(Some("//catalog.example/parts/"), "../../names.xml"),
        "//catalog.example/names.xml"
    );
    assert_eq!(
        resolve_uri_reference(Some("//catalog.example/parts/"), "//other.example/x.xml"),
        "//other.example/x.xml"
    );
    assert_eq!(
        resolve_uri_reference(Some("//catalog.example"), "names.xml"),
        "//catalog.example/names.xml"
    );
}

#[test]
fn path_like_resolution_preserves_document_for_same_document_references() {
    // Fragment- and query-only references address the current document. Directory fallback
    // must not replace its filename when the base is not parseable as an absolute URL.
    assert_eq!(
        resolve_uri_reference(Some("styles/main.xsl"), "#part"),
        "styles/main.xsl#part"
    );
    assert_eq!(
        resolve_uri_reference(Some("main.xsl#old"), "?mode=compact"),
        "main.xsl?mode=compact"
    );
    assert_eq!(
        resolve_uri_reference(Some("main.xsl?old=yes#part"), "#new"),
        "main.xsl?old=yes#new"
    );
}

#[test]
fn path_like_resolution_ignores_query_and_fragment_slashes() {
    assert_eq!(
        resolve_uri_reference(Some("styles/main.xsl?mirror=/old/file#part"), "sub/"),
        "styles/sub/"
    );
}

#[test]
fn rootless_absolute_base_preserves_its_scheme_and_path() {
    // XML Base section 4 delegates this merge to RFC 3986 section 5.2.2: a relative
    // reference inherits the scheme and merges with the rootless base path.
    assert_eq!(
        resolve_uri_reference(Some("memory:styles/main.xsl"), "../modules/shared.xsl"),
        "memory:modules/shared.xsl"
    );
    assert_eq!(
        resolve_uri_reference(Some("memory:main.xsl?old=yes#part"), "modules/"),
        "memory:modules/"
    );
}

#[test]
fn explicit_encoding_cannot_be_overridden_by_a_conflicting_bom() {
    // Resolver metadata is authoritative. Both metering and materialization
    // must reject UTF-16 bytes when the caller selected UTF-8.
    let utf16 = [0xFF, 0xFE, b'A', 0x00];
    assert!(decode_resource(&utf16, Some("UTF-8"), true, usize::MAX).is_err());
}

#[test]
fn xml_encoding_detection_covers_declarations_initial_patterns_and_errors() {
    // External XML must follow the XML encoding autodetection contract when resolver metadata
    // is absent, while unsupported labels and encodings fail instead of decoding lossy text.
    let latin1 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><root>caf\xe9</root>";
    assert_eq!(
        decode_resource(latin1, None, true, usize::MAX).expect("Latin-1 declaration is supported"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><root>café</root>"
    );
    assert_eq!(
        decode_resource(&[0x80], Some("ISO-8859-1"), false, usize::MAX)
            .expect("Latin-1 metadata preserves the C1 range"),
        "\u{80}"
    );
    assert_eq!(
        decode_resource(&[0x80], Some("windows-1252"), false, usize::MAX)
            .expect("Windows-1252 remains a distinct supported encoding"),
        "€"
    );

    let utf16 = "<?xml version=\"1.0\" encoding=\"UTF-16LE\"?><root>λ</root>"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    assert!(
        decode_resource(&utf16, None, true, usize::MAX)
            .expect("UTF-16 initial pattern is detected")
            .contains("λ")
    );

    assert!(
        decode_resource(
            b"<?xml encoding=\"X-UNKNOWN\"?><root/>",
            None,
            true,
            usize::MAX,
        )
        .is_err()
    );
    assert!(matches!(
        decode_resource(&[0, 0, 0, b'<'], None, true, usize::MAX),
        Err(crate::xml_input_shared::Error::MissingEncodingDeclaration(
            "UTF-32"
        ))
    ));
    assert!(decode_resource(&[0, 0, b'<', 0], None, true, usize::MAX).is_err());
}

#[test]
fn decoded_resource_limit_is_enforced_during_materialization() {
    // The resolver boundary must reject expansion before retaining an
    // oversized decoded String; a separate sizing decode would double work.
    let latin1 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><root>caf\xe9</root>";
    let expected =
        decode_resource(latin1, None, true, usize::MAX).expect("the Latin-1 fixture must decode");
    assert!(decode_resource(latin1, None, true, expected.len() - 1).is_err());
    let materialized = expected
        .len()
        .saturating_add("ISO-8859-1".len() - "UTF-8".len());
    assert_eq!(
        decode_resource(latin1, None, true, materialized)
            .expect("the exact materialization budget must be accepted"),
        expected
    );
}
