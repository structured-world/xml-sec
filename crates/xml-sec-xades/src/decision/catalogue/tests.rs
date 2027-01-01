use super::{Catalogue, Distinct, Placed, distinct, position};
use alloc::sync::Arc;
use structured_asn1::Parser;
use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
use structured_ltv::validation::long_term::Object;
use structured_pkix::Certificate;
use xml_sec::XmlDocument;
use xml_sec::document::NodeIdentity;

const ISSUER: &[u8] = include_bytes!("../../../tests/fixtures/levels/issuer.der");
const ROOT: &[u8] = include_bytes!("../../../tests/fixtures/levels/root.der");

fn memory(work: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 20, work)))
}

/// The two elements of a document, in its order.
fn places() -> [NodeIdentity; 2] {
    let document = XmlDocument::parse("<a><b/></a>").unwrap();
    document.with_view(|view| {
        let root = view.document().root_element();
        [root, root.first_element_child().unwrap()].map(|node| view.identity_of(node).unwrap())
    })
}

fn placed<T>(bytes: &[u8], value: T, place: Option<NodeIdentity>) -> Placed<'_, T> {
    Placed {
        bytes,
        value,
        place,
    }
}

#[test]
fn a_value_carried_twice_is_one_object_at_both_places() {
    // A responder certificate after an archive timestamp and again inside an
    // OCSP response before it is one object: the statement it signs cites
    // that object, which the copy the timestamp covers proves. What only the
    // caller supplies is an object without a place, so nothing covers it.
    let [first, second] = places();
    let entries = [
        placed(b"responder", 'a', Some(first)),
        placed(b"anchor", 'b', None),
        placed(b"responder", 'c', Some(second)),
    ];
    let found = distinct(&entries, &memory(1 << 20)).unwrap();
    assert_eq!(&found.values[..], ['a', 'b']);
    assert_eq!(&found.places[..], [(0, first), (0, second)]);
}

#[test]
fn every_kind_of_object_has_its_own_numbers() {
    // The long-term process tells objects apart by number alone: one shared
    // by a certificate and a CRL would prove one through the other.
    let account = memory(1 << 24);
    let parser = Parser::der(account.clone());
    let [issuer, root] = [ISSUER, ROOT].map(|der| Certificate::read(&parser, der, 0).unwrap());
    let [first, second] = places();
    let certificates = distinct(
        &[
            placed(ISSUER, &issuer, Some(first)),
            placed(ROOT, &root, None),
        ],
        &account,
    )
    .unwrap();
    let lists: Distinct<()> = distinct(&[placed(b"crl", (), Some(second))], &account).unwrap();
    let responses = distinct(&[placed(b"ocsp", (), Some(first))], &account).unwrap();
    let catalogue = Catalogue::new(2, &certificates, &lists, &responses, &account).unwrap();
    let number = |certificate| {
        let found = catalogue.certificate(certificate, &account).unwrap();
        found.map(|(object, _)| object)
    };
    assert_eq!(Catalogue::VALUE, Object(0));
    assert_eq!(
        [Catalogue::token(0), Catalogue::token(1)],
        [Object(1), Object(2)]
    );
    assert_eq!(number(&issuer), Some(Object(3)));
    assert_eq!(number(&root), Some(Object(4)));
    assert_eq!(
        [catalogue.source(0), catalogue.source(1)],
        [Object(5), Object(6)]
    );
    assert_eq!(catalogue.count(), 7);
    let covered: alloc::vec::Vec<_> = catalogue.places().collect();
    assert_eq!(
        covered,
        [(Object(3), first), (Object(5), second), (Object(6), first)]
    );
}

#[test]
fn a_search_pays_for_each_certificate_it_compares() {
    // A document chooses how many certificates of one length a signer is
    // looked up among. Those of another length are told apart unread.
    let account = memory(1 << 24);
    let parser = Parser::der(account.clone());
    let [issuer, root] = [ISSUER, ROOT].map(|der| Certificate::read(&parser, der, 0).unwrap());
    assert_ne!(ISSUER.len(), ROOT.len());
    let find = |work| position(&issuer, [&root, &issuer], &memory(work));
    let cost = 2 + ISSUER.len();
    assert_eq!(find(cost - 1), Err(MemoryError::WorkExceeded));
    assert_eq!(find(cost), Ok(Some(1)));
    assert_eq!(position(&issuer, [&root], &memory(1)), Ok(None));
}

#[test]
fn a_lookup_pays_for_the_bytes_it_compares() {
    // The certificates come from the document: a lookup that charged its
    // steps alone would compare megabytes for free.
    let account = memory(1 << 24);
    let parser = Parser::der(account.clone());
    let issuer = Certificate::read(&parser, ISSUER, 0).unwrap();
    let certificates = distinct(&[placed(ISSUER, &issuer, None)], &account).unwrap();
    let none: Distinct<()> = distinct(&[], &account).unwrap();
    let catalogue = Catalogue::new(0, &certificates, &none, &none, &account).unwrap();
    let short = catalogue.certificate(&issuer, &memory(ISSUER.len() - 1));
    assert!(
        matches!(
            short,
            Err(crate::Error::Resource(MemoryError::WorkExceeded))
        ),
        "a lookup below its cost"
    );
    let enough = catalogue.certificate(&issuer, &memory(ISSUER.len()));
    assert!(matches!(enough, Ok(Some((Object(1), _)))));
}
