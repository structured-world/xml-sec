use super::{Catalogue, Record, data};
use crate::decision::catalogue::{Distinct, Placed, distinct};
use alloc::sync::Arc;
use structured_asn1::Parser;
use structured_asn1::memory::{Memory, MemoryAccount};
use structured_pkix::Certificate;
use structured_pkix::temporal::Instant;

const ISSUER: &[u8] = include_bytes!("../../../tests/fixtures/levels/issuer.der");
const ROOT: &[u8] = include_bytes!("../../../tests/fixtures/levels/root.der");
const IMPOSTOR: &[u8] = include_bytes!("../../../tests/fixtures/levels/impostor-root.der");

#[test]
fn a_delta_crl_finding_keeps_its_complete_crl_as_provenance() {
    // A delta CRL's status stands only with the complete CRL it is read
    // against: past validation must prove both, so the complete CRL and its
    // signer travel with the finding, and a finding whose complete CRL was
    // signed by an uncatalogued certificate cannot be used at all.
    let memory = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
    let parser = Parser::der(memory.clone());
    let [issuer, root, unknown] =
        [ISSUER, ROOT, IMPOSTOR].map(|der| Certificate::read(&parser, der, 0).unwrap());
    let known = [&issuer, &root].map(|certificate| Placed {
        bytes: certificate.as_bytes(),
        value: certificate,
        place: None,
    });
    let certificates = distinct(&known, &memory).unwrap();
    let lists = [b"base", b"delt"].map(|bytes| Placed {
        bytes,
        value: (),
        place: None,
    });
    let lists = distinct(&lists, &memory).unwrap();
    let responses: Distinct<()> = distinct(&[], &memory).unwrap();
    let catalogue = Catalogue::new(0, &certificates, &lists, &responses, &memory).unwrap();
    let read = |base| {
        let record = Record {
            source: 1,
            signer: &issuer,
            base,
            issued: Instant::new(1_700_000_000, 0).unwrap(),
            fresh_before: None,
            revoked: None,
        };
        data(&[record], &catalogue, &memory).unwrap()
    };

    let delta = read(Some((0, &root)));
    let base = delta[0].base.expect("the delta keeps its complete CRL");
    assert_eq!(base.object, catalogue.source(0));
    assert_eq!(delta[0].object, catalogue.source(1));
    assert_ne!(base.issuer, delta[0].issuer);
    assert!(read(None)[0].base.is_none());
    assert_eq!(read(Some((0, &unknown))).len(), 0);
}
