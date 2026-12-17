use super::*;
use crate::policy::VerificationPolicy;

const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

fn template(children: &str) -> Result<X509DataTemplate, X509DataTemplateError> {
    let xml = format!(
        "<X509Data xmlns=\"{XMLDSIG_NS}\" xmlns:d=\"{XMLDSIG11_NS}\">{children}</X509Data>"
    );
    let tree = OwnedTree::parse_with_policy(&xml, &VerificationPolicy::default())
        .expect("the template parses");
    let root = tree.root_element().expect("a root");
    read_x509_data_template(&tree, root)
}

#[test]
fn empty_children_are_generated_and_filled_ones_kept() {
    // An empty child asks for its data; white space counts as empty; a child
    // with content is written as it is; another element is no X.509 data.
    let read = template(
        "<X509Certificate/><X509SubjectName>\n</X509SubjectName>\
         <X509SKI>AAAA</X509SKI><Other xmlns=\"urn:x\"/>",
    )
    .expect("a template");
    assert_eq!(
        read.generated,
        BTreeSet::from([X509DataChild::Certificate, X509DataChild::SubjectName])
    );
    assert_eq!(read.provided, BTreeSet::from([X509DataChild::Ski]));
    assert_eq!(read.digest_algorithm, None);
}

#[test]
fn the_digest_algorithm_comes_from_the_one_empty_digest() {
    // A filled digest is kept without an Algorithm being read; the empty one
    // names the digest to generate.
    let read = template(&format!(
        "<d:X509Digest>AAAA</d:X509Digest><d:X509Digest Algorithm=\"{SHA256}\"/>"
    ))
    .expect("a template");
    assert_eq!(read.digest_algorithm.as_deref(), Some(SHA256));
    assert!(read.generated.contains(&X509DataChild::Digest));
    assert!(read.provided.contains(&X509DataChild::Digest));
}

#[test]
fn two_empty_digests_or_one_without_algorithm_are_refused() {
    // Two empty digests ask for two digests the signer cannot tell apart;
    // an empty digest without Algorithm names none.
    assert_eq!(
        template(&format!(
            "<d:X509Digest Algorithm=\"{SHA256}\"/><d:X509Digest Algorithm=\"{SHA256}\"/>"
        )),
        Err(X509DataTemplateError::SecondEmptyDigest)
    );
    // An empty Algorithm names no digest either.
    for digest in ["<d:X509Digest/>", "<d:X509Digest Algorithm=\"\"/>"] {
        assert_eq!(
            template(digest),
            Err(X509DataTemplateError::DigestWithoutAlgorithm),
            "{digest}"
        );
    }
}
