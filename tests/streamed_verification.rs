//! Verification of a signature while its document is read gives what the
//! operation on the whole document gives, or names what it cannot process.

#![cfg(all(feature = "xmldsig-sign", feature = "xml-backend-xmloxide"))]

#[path = "support/serial_digests.rs"]
mod serial_digests;

use std::collections::BTreeMap;

use serial_digests::SerialDigests;
use sha2::{Digest, Sha256};
use xml_sec::policy::{
    PolicyViolation, SigningPolicy, StreamingSourceReplay, VerificationPolicy,
    VerificationTrustMode,
};
use xml_sec::xmldsig::{
    DefaultKeyResolver, DocumentSource, DsigError, DsigStatus, FailureReason, HmacSigningKey,
    HmacVerificationKey, NotStreamable, RereadableSource, SignContext, SourceError, StreamedInput,
    StreamedVerification, UriTypeSet, VerifyContext, VerifyResult,
};
use xml_sec::{XmlBackend, XmlDocument};

const SECRET: [u8; 32] = [0x5a; 32];
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";
const INCLUSIVE: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const COMMENTS: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
const INCLUSIVE_1_1: &str = "http://www.w3.org/2006/12/xml-c14n11";
const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";

/// Bytes handed out in pieces, counting how often they are asked for.
struct Bytes {
    /// What each reading returns; the last one repeats.
    readings: Vec<Vec<u8>>,
    piece: usize,
    offset: usize,
    reads: usize,
    restarts: usize,
}

impl Bytes {
    fn new(bytes: &[u8], piece: usize) -> Self {
        Self {
            readings: vec![bytes.to_vec()],
            piece,
            offset: 0,
            reads: 0,
            restarts: 0,
        }
    }
}

impl DocumentSource for Bytes {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SourceError> {
        self.reads += 1;
        let bytes = &self.readings[self.restarts.min(self.readings.len() - 1)];
        let rest = &bytes[self.offset..];
        let count = rest.len().min(buffer.len()).min(self.piece);
        buffer[..count].copy_from_slice(&rest[..count]);
        self.offset += count;
        Ok(count)
    }
}

impl RereadableSource for Bytes {
    fn restart(&mut self) -> Result<(), SourceError> {
        self.restarts += 1;
        self.offset = 0;
        Ok(())
    }
}

fn reference(uri: &str, transforms: &[&str]) -> String {
    let transforms: String = transforms
        .iter()
        .map(|algorithm| match *algorithm {
            XPATH => {
                format!("<Transform Algorithm='{XPATH}'><XPath>self::text()</XPath></Transform>")
            }
            algorithm => format!("<Transform Algorithm='{algorithm}'/>"),
        })
        .collect();
    let transforms = if transforms.is_empty() {
        transforms
    } else {
        format!("<Transforms>{transforms}</Transforms>")
    };
    format!(
        "<Reference URI=\"{uri}\">{transforms}<DigestMethod \
         Algorithm='http://www.w3.org/2001/04/xmlenc#sha256'/><DigestValue/></Reference>"
    )
}

/// A signature template; `after` follows its value.
fn signature(references: &[String], after: &str) -> String {
    format!(
        "<Signature xmlns='http://www.w3.org/2000/09/xmldsig#'><SignedInfo>\
         <CanonicalizationMethod Algorithm='{EXCLUSIVE}'/><SignatureMethod \
         Algorithm='http://www.w3.org/2001/04/xmldsig-more#hmac-sha256'/>{}</SignedInfo>\
         <SignatureValue/>{after}</Signature>",
        references.concat()
    )
}

fn sign(template: &str) -> String {
    let mut policy = SigningPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    SignContext::new(&HmacSigningKey::new(SECRET.to_vec()).expect("test key"))
        .policy(policy)
        .external_resources(&resources())
        .sign_template(template)
        .expect("the template is signed")
        .output
}

fn resources() -> BTreeMap<String, Vec<u8>> {
    [
        ("http://h/plain".into(), b"plain".to_vec()),
        ("http://h/encoded".into(), b"cGxh\naW4=".to_vec()),
    ]
    .into()
}

fn policy() -> VerificationPolicy {
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy
}

fn key() -> HmacVerificationKey {
    HmacVerificationKey::new(SECRET.to_vec()).expect("test key")
}

/// Runs `verify` with a context for `policy`.
fn with_context<R>(policy: VerificationPolicy, verify: impl FnOnce(VerifyContext<'_>) -> R) -> R {
    let key = key();
    let resources = resources();
    verify(
        VerifyContext::new()
            .policy(policy)
            .xml_backend(XmlBackend::Xmloxide)
            .key(&key)
            .external_resources(&resources)
            .store_pre_digest(true),
    )
}

fn streamed(
    document: impl AsRef<[u8]>,
    policy: VerificationPolicy,
) -> Result<StreamedVerification, DsigError> {
    let mut source = Bytes::new(document.as_ref(), usize::MAX);
    with_context(policy, |context| {
        context.verify_streamed(StreamedInput::Once(&mut source))
    })
}

/// Everything a result says, apart from identities of nodes.
fn shown(result: &VerifyResult) -> String {
    let mut references = result.signed_info_references.clone();
    for reference in &mut references {
        reference.reference_identity = None;
        reference.target_identity = None;
    }
    format!(
        "{:#?}",
        (
            &result.key_trust,
            &result.status,
            references,
            &result.manifest_references,
            &result.canonicalized_signed_info,
            &result.policy,
        )
    )
}

/// Asserts that `xml` is verified alike, however its bytes arrive.
fn same_as_whole(xml: &str) -> StreamedVerification {
    let expected = shown(
        &with_context(policy(), |context| context.verify(xml)).expect("the document is processed"),
    );
    let mut last = None;
    for piece in [1, 7, usize::MAX] {
        let mut source = Bytes::new(xml.as_bytes(), piece);
        let verification = with_context(policy(), |context| {
            context.verify_streamed(StreamedInput::Rereadable(&mut source))
        })
        .expect("the document is processed");
        assert_eq!(source.restarts, 0, "a second reading needs permission");
        assert!(!verification.reread);
        assert_eq!(&*verification.document_digest, &*Sha256::digest(xml));
        assert_eq!(shown(&verification.result), expected, "{xml}");
        last = Some(verification);
    }
    last.expect("the document was verified")
}

fn covered<'x>(xml: &'x str, verification: &StreamedVerification) -> Vec<Option<&'x str>> {
    verification
        .references
        .iter()
        .map(|reference| {
            reference.element.as_ref().map(|element| {
                let place = |byte| usize::try_from(byte).expect("small");
                &xml[place(element.bytes.start)..place(element.bytes.end)]
            })
        })
        .collect()
}

/// Content before, around, inside and after the signature, in every form that
/// is streamed.
fn documents() -> Vec<String> {
    let head = "<?xml version='1.0'?>\n<!--c--><?p i?>\n";
    let tail = "\n<!--d--><?q?>\n";
    let whole = [
        reference("", &[ENVELOPED, INCLUSIVE]),
        reference("", &[ENVELOPED]),
        reference("#xpointer(/)", &[ENVELOPED, COMMENTS]),
        reference("", &[ENVELOPED, COMMENTS]),
        reference("", &[ENVELOPED, EXCLUSIVE]),
        reference("", &[ENVELOPED, INCLUSIVE_1_1]),
    ];
    let parts = [
        reference("#before", &[EXCLUSIVE]),
        reference("#after", &[INCLUSIVE]),
        reference("#inside", &[]),
        reference("#xpointer(id('after'))", &[COMMENTS]),
        reference("#encoded", &[BASE64]),
        reference("#twice", &[BASE64, BASE64]),
        reference("http://h/plain", &[]),
        reference("http://h/encoded", &[BASE64]),
        reference("#around", &[ENVELOPED, EXCLUSIVE]),
    ];
    let after = "<Object Id='inside'><x:o xmlns:x='u:x'>o</x:o></Object>";
    let body = |signature: &str| {
        format!(
            "<r xmlns='u:r' xmlns:p='u:p' xml:lang='en'><before ID='before'>1<!--b--></before>\
             <around ID='around'><p:a/>{signature}é</around>\
             <after ID='after'><!--a--><p:b p:z='1'>&#13;&lt;</p:b></after>\
             <e ID='encoded'>cGxh<i>aW4</i>=</e><e ID='twice'>Y0d4aGFXND0=</e></r>"
        )
    };
    vec![
        format!("{head}{}{tail}", body(&signature(&whole, after))),
        format!("{head}{}{tail}", body(&signature(&parts, after))),
        body(&signature(&parts[1..6], after)),
        // The signature is the document.
        signature(&parts[2..3], after),
    ]
}

/// The status, every Reference's outcome and digest input, and the canonical
/// `SignedInfo` do not depend on whether the tree is there.
#[test]
fn a_valid_signature_verifies_as_in_the_whole_document() {
    for template in documents() {
        let xml = sign(&template);
        let verification = same_as_whole(&xml);
        assert_eq!(verification.result.status, DsigStatus::Valid, "{xml}");
        for (reference, result) in verification
            .references
            .iter()
            .zip(&verification.result.signed_info_references)
        {
            let digest = reference.digest.expect("a digest was computed");
            let input = result.pre_digest_data.as_ref().expect("input was kept");
            assert_eq!(&*digest, &*Sha256::digest(input));
        }
    }
}

/// A change to what a Reference covers fails that Reference and no other one,
/// wherever it lies; a change to the signature processes no Reference.
#[test]
fn a_changed_document_fails_as_in_the_whole_document() {
    let xml = sign(&documents()[1]);
    for (from, to, failing) in [
        (">1<!--b-->", ">2<!--b-->", Some(vec![0])),
        ("p:z='1'", "p:z='2'", Some(vec![1, 3])),
        ("<!--a-->", "<!--z-->", Some(vec![3])),
        (">o</x:o>", ">O</x:o>", Some(vec![2])),
        ("cGxh<i>", "cGxi<i>", Some(vec![4])),
        ("é</around>", "e</around>", Some(vec![8])),
        // Not Base64 at all, which is this Reference's failure too.
        ("Y0d4aGFXND0=", "*", Some(vec![5])),
        // Digested by no Reference.
        ("<before ID", "<b/><before ID", Some(vec![])),
        ("<DigestValue>", "<DigestValue> ", None),
    ] {
        let changed = xml.replacen(from, to, 1);
        assert_ne!(changed, xml, "{from}");
        let verification = same_as_whole(&changed);
        let results = &verification.result.signed_info_references;
        let Some(failing) = failing else {
            assert_eq!(
                verification.result.status,
                DsigStatus::Invalid(FailureReason::SignatureMismatch)
            );
            assert!(
                results
                    .iter()
                    .all(|result| result.status == DsigStatus::NotProcessed)
            );
            assert!(
                verification
                    .references
                    .iter()
                    .all(|reference| reference.element.is_none() && reference.digest.is_none())
            );
            continue;
        };
        let failed: Vec<_> = (0..results.len())
            .filter(|&index| results[index].status != DsigStatus::Valid)
            .collect();
        assert_eq!(failed, failing, "{from}");
    }
}

/// An ID on no element or on two selects nothing, wherever the second one
/// lies, even if the signature holds the first one.
#[test]
fn a_missing_or_ambiguous_id_selects_nothing() {
    let template = |before: &str, inside: &str, after: &str| {
        format!(
            "<r>{before}{}{after}</r>",
            signature(
                &[reference("#t", &[EXCLUSIVE])],
                &format!("<Object><i{inside}/></Object>")
            )
        )
    };
    for (before, inside, after) in [
        ("<a ID='t'/>", "", "<a/>"),
        ("<a/>", " ID='t'", "<a/>"),
        ("<a/>", "", "<a ID='t'/>"),
    ] {
        let xml = sign(&template(before, inside, after));
        let verification = same_as_whole(&xml);
        assert_eq!(verification.result.status, DsigStatus::Valid);
        assert_eq!(covered(&xml, &verification).len(), 1);
        assert!(covered(&xml, &verification)[0].is_some());
        for (from, to) in [
            ("ID='t'", "ID='u'"),
            ("<r>", "<r><b ID='t'/>"),
            ("</r>", "<b ID='t'/></r>"),
            ("<Object>", "<Object><b ID='t'/>"),
        ] {
            let verification = same_as_whole(&xml.replacen(from, to, 1));
            assert_ne!(verification.result.status, DsigStatus::Valid, "{from}");
            assert!(verification.references[0].element.is_none());
            assert!(verification.references[0].digest.is_none());
        }
    }
}

/// Evidence gives the place of each element in the document's own bytes and
/// tree, inside the signature as well as outside.
#[test]
fn elements_are_named_by_their_place() {
    let xml = sign(&documents()[1]);
    let verification = same_as_whole(&xml);
    let covered = covered(&xml, &verification);
    let starts = [
        Some("<before ID='before'>1"),
        Some("<after ID='after'>"),
        Some("<Object Id='inside'>"),
        Some("<after ID='after'>"),
        Some("<e ID='encoded'>"),
        Some("<e ID='twice'>"),
        None,
        None,
        Some("<around ID='around'>"),
    ];
    for (covered, start) in covered.iter().zip(starts) {
        assert_eq!(covered.is_some(), start.is_some());
        if let (Some(covered), Some(start)) = (covered, start) {
            assert!(covered.starts_with(start), "{covered}");
            let name = start[1..].split(' ').next().expect("the tag is named");
            assert!(covered.ends_with(&format!("</{name}>")), "{covered}");
        }
    }
    let path = |element: &xml_sec::xmldsig::StreamedElement| {
        element
            .path
            .iter()
            .map(|step| (step.local_name.clone(), step.position))
            .collect::<Vec<_>>()
    };
    let named = |steps: &[(&str, u64)]| {
        steps
            .iter()
            .map(|&(name, position)| (name.to_owned(), position))
            .collect::<Vec<_>>()
    };
    let around = [("r", 1), ("around", 2), ("Signature", 2)];
    assert_eq!(path(&verification.signature), named(&around));
    let inside = verification.references[2]
        .element
        .as_ref()
        .expect("the element was met");
    let mut expected = around.to_vec();
    expected.push(("Object", 3));
    assert_eq!(path(inside), named(&expected));
    assert_eq!(
        inside.path[3].namespace.as_deref(),
        Some("http://www.w3.org/2000/09/xmldsig#")
    );
}

/// White space before the document element is not part of it, whatever else
/// precedes it: evidence starts at the tag of a covered element and of a
/// signature that is the document.
#[test]
fn a_document_element_starts_at_its_tag() {
    let covering = format!(
        "<r ID='r'>{}</r>",
        signature(&[reference("#r", &[ENVELOPED, EXCLUSIVE])], "")
    );
    let alone = signature(&[reference("http://h/plain", &[])], "");
    for head in [
        "",
        "\n ",
        "<?xml version='1.0'?>\r\n",
        "<!--c-->\n ",
        "<?xml version='1.0'?>\n<!--c--><?p i?>\r\n\t",
    ] {
        let xml = sign(&format!("{head}{covering}\n"));
        let verification = same_as_whole(&xml);
        assert_eq!(verification.result.status, DsigStatus::Valid);
        let element = xml[head.len()..].trim_end();
        assert_eq!(covered(&xml, &verification), [Some(element)], "{head:?}");

        let xml = sign(&format!("{head}{alone}\n"));
        let bytes = same_as_whole(&xml).signature.bytes;
        let expected = (head.len() as u64)..(xml.trim_end().len() as u64);
        assert_eq!(bytes, expected, "{head:?}");
    }
}

/// UTF-16 is decoded in pieces, and places are given in its own bytes.
#[test]
fn a_utf16_document_is_measured_in_its_own_bytes() {
    let xml = sign(&format!(
        "<r>\u{1F600}<a ID='t'>é</a>{}</r>",
        signature(
            &[reference("#t", &[EXCLUSIVE]), reference("#i", &[EXCLUSIVE])],
            "<Object>\u{1F600}<i ID='i'>€</i></Object>"
        )
    ));
    let bytes: Vec<u8> = [0xFEFF]
        .into_iter()
        .chain(xml.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    let verification = streamed(&bytes, policy()).expect("the document is processed");
    assert_eq!(verification.result.status, DsigStatus::Valid);
    for (reference, expected) in verification
        .references
        .iter()
        .zip(["<a ID='t'>é</a>", "<i ID='i'>€</i>"])
    {
        let place = |byte| usize::try_from(byte).expect("small");
        let range = &reference
            .element
            .as_ref()
            .expect("the element was met")
            .bytes;
        let units: Vec<_> = bytes[place(range.start)..place(range.end)]
            .chunks(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .collect();
        assert_eq!(
            String::from_utf16(&units).expect("whole characters"),
            expected
        );
    }
}

fn signed_late() -> String {
    sign(&format!(
        "<r><a>{}</a>{}</r>",
        "x".repeat(100_000),
        signature(&[reference("", &[ENVELOPED])], "")
    ))
}

fn replaying(prefix: usize) -> VerificationPolicy {
    let mut policy = policy();
    policy.resources.max_streamed_prefix_bytes = prefix;
    policy.xml.streaming_source_replay = StreamingSourceReplay::AllowOnce;
    policy
}

/// Content before the signature is held up to the limit and not beyond it.
/// Without permission the source is not read again, though it could be.
#[test]
fn a_prefix_beyond_the_limit_needs_permission() {
    let xml = signed_late();
    let end = xml.find("</Signature>").expect("the document is signed") + "</Signature>".len();
    for (prefix, fits) in [(end, true), (end - 1, false)] {
        let mut policy = replaying(prefix);
        policy.xml.streaming_source_replay = StreamingSourceReplay::Forbid;
        let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
        let outcome = with_context(policy, |context| {
            context.verify_streamed(StreamedInput::Rereadable(&mut source))
        });
        assert_eq!(source.restarts, 0);
        if fits {
            let verification = outcome.expect("the prefix is held");
            assert_eq!(verification.result.status, DsigStatus::Valid);
        } else {
            assert!(matches!(
                outcome,
                Err(DsigError::Policy(PolicyViolation::SourceReplayForbidden { maximum }))
                    if maximum == prefix
            ));
        }
    }
}

/// With permission the source is read a second time, once, and the evidence
/// says so; a source that cannot do that is refused as such.
#[test]
fn a_permitted_source_is_read_twice() {
    let xml = signed_late();
    let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
    let verification = with_context(replaying(1000), |context| {
        context.verify_streamed(StreamedInput::Rereadable(&mut source))
    })
    .expect("the source is read again");
    assert_eq!(verification.result.status, DsigStatus::Valid);
    assert!(verification.reread);
    assert_eq!(source.restarts, 1);

    assert!(matches!(
        streamed(&xml, replaying(1000)),
        Err(DsigError::SourceReadOnce { maximum: 1000 })
    ));
}

/// A document that is another one at its second reading has no result, even
/// if each reading alone would be accepted.
#[test]
fn a_source_that_changes_is_refused() {
    let xml = signed_late();
    let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
    // A comment that no canonical form keeps.
    source
        .readings
        .push(xml.replace("</r>", "</r><!--c-->").into_bytes());
    let outcome = with_context(replaying(1000), |context| {
        context.verify_streamed(StreamedInput::Rereadable(&mut source))
    });
    assert!(matches!(outcome, Err(DsigError::SourceChanged)));
}

/// A document that is longer at its second reading is another one, whatever
/// limit the longer one would reach.
#[test]
fn a_source_that_grows_is_reported_as_changed() {
    let xml = signed_late();
    let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
    source
        .readings
        .push(xml.replace("</r>", "</r><!--c-->").into_bytes());
    let mut limited = replaying(1000);
    limited.resources.max_streamed_document_bytes = xml.len();
    let outcome = with_context(limited, |context| {
        context.verify_streamed(StreamedInput::Rereadable(&mut source))
    });
    assert!(
        matches!(outcome, Err(DsigError::SourceChanged)),
        "{outcome:?}"
    );
}

/// The first byte too many decides: nothing more is asked of the source, which
/// may fail or never answer.
#[test]
fn a_source_is_not_read_on_past_a_refusal() {
    /// Gives each reading in turn and fails where the last one ends.
    struct Failing {
        readings: Vec<Vec<u8>>,
        offset: usize,
    }

    impl DocumentSource for Failing {
        fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SourceError> {
            let rest = &self.readings[0][self.offset..];
            if rest.is_empty() && self.readings.len() == 1 {
                return Err("the connection was reset".into());
            }
            let count = rest.len().min(buffer.len());
            buffer[..count].copy_from_slice(&rest[..count]);
            self.offset += count;
            Ok(count)
        }
    }

    impl RereadableSource for Failing {
        fn restart(&mut self) -> Result<(), SourceError> {
            self.readings.remove(0);
            self.offset = 0;
            Ok(())
        }
    }

    let xml = signed_late();
    let longer = format!("{xml}\n");
    let verify = |readings: &[&str], policy| {
        let mut source = Failing {
            readings: readings.iter().map(|xml| xml.as_bytes().to_vec()).collect(),
            offset: 0,
        };
        with_context(policy, |context| {
            context.verify_streamed(StreamedInput::Rereadable(&mut source))
        })
    };

    let outcome = verify(&[&xml, &longer], replaying(1000));
    assert!(
        matches!(outcome, Err(DsigError::SourceChanged)),
        "{outcome:?}"
    );

    let mut limited = policy();
    limited.resources.max_streamed_document_bytes = xml.len();
    let outcome = verify(&[&longer], limited);
    assert!(matches!(outcome, Err(DsigError::Policy(_))), "{outcome:?}");

    let mut limited = policy();
    limited.resources.max_streaming_work_bytes = 10;
    let outcome = verify(&["<r>1234567</r>"], limited);
    assert!(matches!(outcome, Err(DsigError::Policy(_))), "{outcome:?}");
}

/// What follows the signature needs nothing from before it, so that a bound on
/// the prefix does not matter; neither does it for a wrong signature, which
/// is reported as wrong.
#[test]
fn the_prefix_is_required_only_when_it_is_covered() {
    let xml = sign(&format!(
        "<r><a>{}</a>{}<b ID='b'/></r>",
        "x".repeat(100_000),
        signature(&[reference("#b", &[EXCLUSIVE])], "")
    ));
    // The IDs before the signature are few enough to be known.
    let mut limited = policy();
    limited.resources.max_streamed_prefix_bytes = 1000;
    let verification = streamed(&xml, limited.clone()).expect("nothing is read again");
    assert_eq!(verification.result.status, DsigStatus::Valid);

    let wrong = signed_late().replacen("<DigestValue>", "<DigestValue> ", 1);
    let verification = streamed(wrong, limited).expect("a wrong signature is an outcome");
    assert_eq!(
        verification.result.status,
        DsigStatus::Invalid(FailureReason::SignatureMismatch)
    );
}

/// When not all earlier IDs are known, an ID met later may be ambiguous.
#[test]
fn unknown_earlier_ids_need_the_prefix() {
    let ids: Vec<_> = (0..100).map(|id| format!("<a ID='i{id}'/>")).collect();
    let ids = ids.concat();
    let template = |id: &str| {
        format!(
            "<r>{ids}<a ID='{id}'/>{}<b ID='b'/></r>",
            signature(&[reference("#b", &[EXCLUSIVE])], "")
        )
    };
    let xml = sign(&template("c"));
    let mut limited = replaying(1000);
    limited.xml.streaming_source_replay = StreamingSourceReplay::Forbid;
    assert!(matches!(
        streamed(&xml, limited),
        Err(DsigError::Policy(
            PolicyViolation::SourceReplayForbidden { .. }
        ))
    ));
    for (xml, status) in [
        (xml.clone(), DsigStatus::Valid),
        (
            xml.replace("ID='c'", "ID='b'"),
            DsigStatus::Invalid(FailureReason::ReferenceProcessingFailure { ref_index: 0 }),
        ),
    ] {
        let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
        let verification = with_context(replaying(1000), |context| {
            context.verify_streamed(StreamedInput::Rereadable(&mut source))
        })
        .expect("the source is read again");
        assert_eq!(verification.result.status, status);
    }
}

fn refusal(xml: &str, policy: VerificationPolicy) -> NotStreamable {
    match streamed(xml, policy) {
        Err(DsigError::NotStreamable(refusal)) => refusal,
        outcome => panic!("{outcome:?}"),
    }
}

/// Transforms that need the tree are refused by name before any content is
/// digested, though the operation on the whole document accepts them.
#[test]
fn transforms_that_need_the_tree_are_named() {
    for (transforms, named) in [
        (vec![ENVELOPED, XPATH], XPATH),
        (vec![ENVELOPED, EXCLUSIVE, INCLUSIVE], INCLUSIVE),
    ] {
        let xml = sign(&format!(
            "<r>{}</r>",
            signature(
                &[reference("", &[ENVELOPED]), reference("", &transforms)],
                ""
            )
        ));
        let whole = with_context(policy(), |context| context.verify(&xml))
            .expect("the document is processed");
        assert_eq!(whole.status, DsigStatus::Valid);
        assert_eq!(
            refusal(&xml, policy()),
            NotStreamable::Transforms {
                reference: 1,
                algorithm: named.into()
            }
        );
        // Not before the signature is known to be right.
        let wrong = xml.replacen("<DigestValue>", "<DigestValue> ", 1);
        assert_eq!(
            streamed(wrong, policy()).expect("an outcome").result.status,
            DsigStatus::Invalid(FailureReason::SignatureMismatch)
        );
    }
}

/// A Manifest matters only under a policy that validates it, before, inside
/// and after the signature.
#[test]
fn a_manifest_to_validate_is_refused() {
    let manifest = format!(
        "<Manifest xmlns='http://www.w3.org/2000/09/xmldsig#'>{}</Manifest>",
        reference("#t", &[]).replace("<DigestValue/>", "<DigestValue>AAAA</DigestValue>")
    );
    let object = format!("<Object>{manifest}</Object>");
    for (before, inside, after) in [
        (&*manifest, "", ""),
        ("", &*object, ""),
        ("", "", &*manifest),
    ] {
        let xml = sign(&format!(
            "<r>{before}{}{after}<a ID='t'/></r>",
            signature(&[reference("#t", &[])], inside)
        ));
        assert_eq!(same_as_whole(&xml).result.status, DsigStatus::Valid);
        let mut policy = policy();
        policy.manifest_processing = xml_sec::policy::ManifestProcessing::Process;
        assert_eq!(refusal(&xml, policy), NotStreamable::Manifest);
    }
}

/// The document type is refused as the tree refuses it where the policy
/// forbids one, and as a limit of streaming where it permits one.
#[test]
fn a_document_type_is_refused() {
    let xml = sign(&format!(
        "<r>{}</r>",
        signature(&[reference("", &[ENVELOPED])], "")
    ));
    let xml = format!("<!DOCTYPE r>{xml}");
    let whole = with_context(policy(), |context| context.verify(&xml)).expect_err("a DTD");
    let read = streamed(&xml, policy()).expect_err("a DTD");
    assert_eq!(read.to_string(), whole.to_string());
    let mut permitting = policy();
    permitting.xml.allow_internal_dtd = true;
    assert_eq!(refusal(&xml, permitting), NotStreamable::DocumentType);
}

/// What makes streaming impossible is refused before the source is read.
#[test]
fn an_unsuitable_request_reads_nothing() {
    let xml = sign(&format!(
        "<r>{}</r>",
        signature(&[reference("", &[ENVELOPED])], "")
    ));
    let document = XmlDocument::parse(xml.clone()).expect("the document is well-formed");
    let node = VerifyContext::new()
        .signature_identities(&document)
        .expect("the document is signed")[0];
    let check = |unsuited: &dyn for<'c> Fn(VerifyContext<'c>) -> VerifyContext<'c>,
                 expected: NotStreamable| {
        let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
        let outcome = with_context(policy(), |context| {
            unsuited(context).verify_streamed(StreamedInput::Rereadable(&mut source))
        });
        match outcome {
            Err(DsigError::NotStreamable(refusal)) => assert_eq!(refusal, expected),
            outcome => panic!("{outcome:?}"),
        }
        assert_eq!(source.reads, 0);
    };
    check(
        &|context| context.provider(&SerialDigests),
        NotStreamable::Provider("serial-digests"),
    );
    check(
        &|context| context.signature(node),
        NotStreamable::NodeSelection,
    );
    #[cfg(feature = "xml-backend-roxmltree")]
    for backend in [XmlBackend::Roxmltree, XmlBackend::Differential] {
        check(
            &|context| context.xml_backend(backend),
            NotStreamable::Backend(backend),
        );
    }
}

fn limit(outcome: Result<StreamedVerification, DsigError>) -> &'static str {
    match outcome {
        Err(DsigError::Policy(
            PolicyViolation::ResourceLimit { resource, .. }
            | PolicyViolation::ResourceLimitExceeded { resource, .. },
        )) => resource,
        outcome => panic!("{outcome:?}"),
    }
}

/// Puts one limit into a policy.
type SetLimit = fn(&mut VerificationPolicy, usize);

/// Each limit admits a document that reaches it and refuses the next byte.
#[test]
fn every_limit_is_exact() {
    let xml = sign(&format!(
        "<r><a>{}</a>{}</r>",
        "<b/>".repeat(1000),
        signature(&[reference("", &[ENVELOPED])], "")
    ));
    let start = xml.find("<Signature").expect("the document is signed");
    let end = xml.find("</Signature>").expect("the document is signed") + "</Signature>".len();
    // The signature is held inside the tags of the elements around it.
    let held = "<r></r>".len() + end - start;

    let limits: [(&str, usize, SetLimit); 2] = [
        ("streamed document bytes", xml.len(), |policy, limit| {
            policy.resources.max_streamed_document_bytes = limit;
        }),
        ("streamed element bytes", held, |policy, limit| {
            policy.resources.max_streamed_element_bytes = limit;
        }),
    ];
    for (name, exact, set) in limits {
        let mut fitting = policy();
        set(&mut fitting, exact);
        let verification = streamed(&xml, fitting).expect(name);
        assert_eq!(verification.result.status, DsigStatus::Valid, "{name}");
        let mut short = policy();
        set(&mut short, exact - 1);
        let resource = limit(streamed(&xml, short));
        assert!(resource.contains("stream"), "{name}: {resource}");
    }

    // The least total that admits the operation is found by bisection, since
    // the number of steps it pays for is not a contract.
    let admits = |total| {
        let mut limited = policy();
        limited.resources.max_streaming_work_bytes = total;
        match streamed(&xml, limited) {
            Ok(verification) => {
                assert_eq!(verification.result.status, DsigStatus::Valid);
                true
            }
            outcome => {
                assert!(limit(outcome).contains("work"));
                false
            }
        }
    };
    let (mut refused, mut admitted) = (0, 20 * xml.len());
    assert!(admits(admitted));
    while refused + 1 < admitted {
        let middle = refused.midpoint(admitted);
        if admits(middle) {
            admitted = middle;
        } else {
            refused = middle;
        }
    }
    assert!(admitted >= 2 * xml.len(), "every step is paid for");
}

/// The node and size limits of a tree apply to what becomes one, not to the
/// document that is read.
#[test]
fn a_document_beyond_the_limits_of_a_tree_is_read() {
    let xml = sign(&format!(
        "<r>{}{}</r>",
        "<b/>".repeat(5000),
        signature(&[reference("", &[ENVELOPED])], "")
    ));
    let mut small = policy();
    small.resources.max_xml_nodes = 100;
    small.resources.max_xml_document_bytes = 5000;
    let whole = with_context(small.clone(), |context| context.verify(&xml));
    assert!(matches!(whole, Err(DsigError::Policy(_))), "{whole:?}");
    let verification = streamed(&xml, small.clone()).expect("no tree is made of it");
    assert_eq!(verification.result.status, DsigStatus::Valid);

    // The signature is a tree.
    small.resources.max_xml_nodes = 5;
    assert!(matches!(streamed(&xml, small), Err(DsigError::Policy(_))));
}

/// Which signature is verified follows the same rules.
#[test]
fn a_signature_is_selected_as_in_the_whole_document() {
    let one = |id: &str, after: &str| {
        sign(&format!(
            "<s ID='{id}'>{}{after}</s>",
            signature(&[reference(&format!("#{id}"), &[ENVELOPED, EXCLUSIVE])], "")
        ))
    };
    let xml = format!("<r>{}{}</r>", one("a", ""), one("b", "<c/>"));
    let run = |start: Option<&str>, xml: &str| {
        with_context(policy(), |context| {
            let context = match start {
                Some(id) => context.start_node_id(id),
                None => context,
            };
            let whole = context.verify(xml);
            let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
            let read = context.verify_streamed(StreamedInput::Once(&mut source));
            match (whole, read) {
                (Ok(whole), Ok(read)) => {
                    let references = read.references.len();
                    assert_eq!(shown(&read.result), shown(&whole));
                    Ok(references)
                }
                (Err(whole), Err(read)) => {
                    assert_eq!(read.to_string(), whole.to_string());
                    Err(read)
                }
                (whole, read) => panic!("{whole:?} {read:?}"),
            }
        })
    };
    assert!(matches!(
        run(None, &xml),
        Err(DsigError::InvalidStructure { .. })
    ));
    assert!(run(Some("a"), &xml).is_ok());
    assert!(run(Some("b"), &xml).is_ok());
    for missing in ["c", "A"] {
        assert!(matches!(
            run(Some(missing), &xml),
            Err(DsigError::SelectedNodeUnavailable { .. })
        ));
    }
    // The second element with the ID comes after the signature.
    let ambiguous = xml.replace("<c/>", "<c ID='a'/>");
    assert!(matches!(
        run(Some("a"), &ambiguous),
        Err(DsigError::SelectedNodeUnavailable { .. })
    ));
    assert!(matches!(
        run(None, "<r/>"),
        Err(DsigError::MissingElement {
            element: "Signature"
        })
    ));
}

/// Fails after its bytes, where another source ends.
struct Failing<'x>(&'x [u8]);

impl DocumentSource for Failing<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, SourceError> {
        if self.0.is_empty() {
            return Err("the connection was reset".into());
        }
        let count = self.0.len().min(buffer.len());
        buffer[..count].copy_from_slice(&self.0[..count]);
        self.0 = &self.0[count..];
        Ok(count)
    }
}

/// Nothing is accepted from a document that is not well-formed to its end, nor
/// from a source that fails.
#[test]
fn a_broken_end_has_no_result() {
    let xml = sign(&format!(
        "<r><a ID='t'/>{}<b/></r>",
        signature(&[reference("#t", &[EXCLUSIVE])], "")
    ));
    for broken in [
        xml.replace("<b/></r>", "<b/>"),
        xml.replace("<b/></r>", "<b></r>"),
        format!("{xml}<r/>"),
    ] {
        assert!(matches!(
            streamed(broken, policy()),
            Err(DsigError::XmlParse(_))
        ));
    }

    let mut source = Failing(xml.as_bytes());
    let outcome = with_context(policy(), |context| {
        context.verify_streamed(StreamedInput::Once(&mut source))
    });
    match outcome {
        Err(DsigError::Source(error)) => assert_eq!(error.to_string(), "the connection was reset"),
        outcome => panic!("{outcome:?}"),
    }
}

/// `KeyInfo` may refer to key material the signature holds and to no other.
#[test]
fn key_material_outside_the_signature_is_refused() {
    let key_info = |uri: &str| {
        format!(
            "<KeyInfo><dsig11:KeyInfoReference \
             xmlns:dsig11='http://www.w3.org/2009/xmldsig11#' URI='{uri}'/></KeyInfo>"
        )
    };
    let named = "<KeyInfo xmlns='http://www.w3.org/2000/09/xmldsig#' ID='k'>\
                 <KeyName>n</KeyName></KeyInfo>";
    let run = |before: &str, inside: &str| {
        let xml = sign(&format!(
            "<r>{before}{}<a ID='t'/></r>",
            signature(
                &[reference("#t", &[])],
                &format!("{}{inside}", key_info("#k"))
            )
        ));
        let mut policy = policy();
        policy.key_trust.mode = VerificationTrustMode::CryptographicOnly;
        policy.uris.key_info_references = UriTypeSet::ALL;
        let resolver = DefaultKeyResolver::default();
        let mut source = Bytes::new(xml.as_bytes(), usize::MAX);
        VerifyContext::new()
            .policy(policy)
            .xml_backend(XmlBackend::Xmloxide)
            .key_resolver(&resolver)
            .verify_streamed(StreamedInput::Once(&mut source))
    };
    match run(named, "") {
        Err(DsigError::NotStreamable(refusal)) => {
            assert_eq!(refusal, NotStreamable::KeyReference { uri: "#k".into() });
        }
        outcome => panic!("{outcome:?}"),
    }
    // Found, though no key is known by that name.
    let outcome = run("", &format!("<Object>{named}</Object>"));
    assert!(
        !matches!(outcome, Err(DsigError::NotStreamable(_))),
        "{outcome:?}"
    );
}
