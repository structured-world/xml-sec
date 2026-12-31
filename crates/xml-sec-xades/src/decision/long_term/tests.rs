use super::{Catalogue, LongTerm, Record, Token, data, past};
use crate::decision::TrustedAnchor;
use crate::decision::catalogue::{Distinct, Placed, distinct};
use crate::decision::chains::{ChainFacts, History, MemberRecords, PathFacts, Route, validity};
use alloc::sync::Arc;
use structured_asn1::Parser;
use structured_asn1::memory::{Memory, MemoryAccount, OwnedVec};
use structured_ltv::pki::status::{ExpiryEvidence, Status};
use structured_ltv::validation::long_term::{Covered, Decision, Object, ValidityModel};
use structured_ltv::validation::{
    Anchor, Chain, Changes, Constraints, Context, Elements, Facts, Family, Format, Hash, HashRule,
    Material, Order, Recognition, Requirements, Scheme, SchemeRule, Signer, SubIndication, Time,
    Value,
};
use structured_pkix::Certificate;
use structured_pkix::temporal::Instant;

const ISSUER: &[u8] = include_bytes!("../../../tests/fixtures/levels/issuer.der");
const ROOT: &[u8] = include_bytes!("../../../tests/fixtures/levels/root.der");
const IMPOSTOR: &[u8] = include_bytes!("../../../tests/fixtures/levels/impostor-root.der");

fn at(seconds: i64) -> Instant {
    Instant::new(seconds, 0).unwrap()
}

fn owned<T>(memory: &Memory, values: impl IntoIterator<Item = T>) -> OwnedVec<T> {
    let mut found = memory.vector();
    for value in values {
        found.try_push(value).unwrap();
    }
    found.into_owned()
}

/// `then` with the issuer and the root, catalogued beside one token and two
/// revocation lists, and with a certificate that is not.
fn with_catalogue(
    then: impl for<'d> FnOnce(&'d Memory, [&'d Certificate<'d>; 3], &'d Catalogue<'d>),
) {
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
    let catalogue = Catalogue::new(1, &certificates, &lists, &responses, &memory).unwrap();
    then(&memory, [&issuer, &root, &unknown], &catalogue);
}

#[test]
fn a_delta_crl_finding_keeps_its_complete_crl_as_provenance() {
    // A delta CRL's status stands only with the complete CRL it is read
    // against: past validation must prove both, so the complete CRL and its
    // signer travel with the finding, and a finding whose complete CRL was
    // signed by an uncatalogued certificate cannot be used at all.
    with_catalogue(|memory, [issuer, root, unknown], catalogue| {
        let read = |base| {
            let record = Record {
                source: 1,
                signer: issuer,
                base,
                issued: at(1_700_000_000),
                fresh_before: None,
                revoked: None,
            };
            data(&[record], catalogue, memory).unwrap()
        };

        let delta = read(Some((0, root)));
        let base = delta[0].base.expect("the delta keeps its complete CRL");
        assert_eq!(base.object, catalogue.source(0));
        assert_eq!(delta[0].object, catalogue.source(1));
        assert_ne!(base.issuer, delta[0].issuer);
        assert!(read(None)[0].base.is_none());
        assert_eq!(read(Some((0, unknown))).len(), 0);
    });
}

const RSA_2048: Scheme = Scheme {
    family: Family::RsaPkcs1,
    bits: 2048,
    exponent_bits: Some(17),
    subgroup_bits: None,
};

/// One accepted chain of `target` below the first anchor, with a clear status
/// signed by `root`.
fn one_chain<'d>(
    memory: &Memory,
    target: &'d Certificate<'d>,
    root: &'d Certificate<'d>,
) -> PathFacts<'d> {
    let own = validity(target);
    let clear = Status::NotRevoked {
        basis: 0,
        later: None,
    };
    let record = Record {
        source: 0,
        signer: root,
        base: None,
        issued: at(1_789_000_000),
        fresh_before: None,
        revoked: None,
    };
    let member = MemberRecords {
        certificate: target,
        records: owned(memory, [record]),
    };
    let chain = ChainFacts {
        chain: Chain::Valid,
        rejection: None,
        route: Route {
            anchor: 0,
            certificates: owned(memory, []),
            checked_at: None,
        },
        statuses: owned(memory, []),
        materials: owned(
            memory,
            [Material {
                hash: None,
                scheme: Some(RSA_2048),
            }],
        ),
        issuers: owned(memory, []),
        retry: None,
        history: Some(History {
            validity: own,
            members: owned(memory, [member]),
        }),
    };
    PathFacts {
        chains: owned(memory, [chain]),
        signer: Signer {
            not_before: own.not_before,
            not_after: own.not_after,
            revocation: clear,
            expiry_evidence: ExpiryEvidence::Unestablished,
        },
        truncated: false,
    }
}

#[test]
fn an_algorithm_that_ended_after_the_signature_was_proven_does_not_refuse_it() {
    // §5.6.2.4.4 step 4: RSA of this size ended after the timestamp and
    // before the validation. It is used in the value and in the certificate,
    // so the timestamp has to cover both, and both have to be named.
    let (stamped, ended, now) = (at(1_790_000_000), at(1_795_000_000), at(1_800_000_000));
    let hashes = [Hash::Sha256, Hash::Sha384].map(|hash| HashRule { hash, until: None });
    let schemes = [SchemeRule {
        family: Family::RsaPkcs1,
        min_bits: 2048,
        min_subgroup_bits: 0,
        until: Some(ended),
    }];
    let requirements = Requirements {
        crypto: Constraints {
            hashes: &hashes,
            schemes: &schemes,
            suites: &[],
            rsa_exponent_bits: None,
        },
        elements: Elements::NONE,
        timestamp_delay: None,
    };
    let value = [Material {
        hash: None,
        scheme: Some(RSA_2048),
    }];
    let anchors = [TrustedAnchor {
        certificate: ROOT,
        recognition: Anchor {
            current: Recognition::Recognized,
            over_interval: Recognition::Recognized,
        },
        recognized_in_past: true,
        sunset: None,
    }];
    let refused = Decision::Finding(SubIndication::CryptoConstraintsFailureNoPoe);
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let every = catalogue.count();
        let decide = |named: &[Material], covered: usize| {
            let paths = one_chain(memory, issuer, root);
            let views = paths.views(&anchors, memory).unwrap();
            let facts = Facts {
                format: Format::Conformant,
                context: Context::Ready,
                signer: Some(paths.signer),
                references: &[],
                value: Value::Verified,
                materials: &value,
                signed_attribute_materials: &[],
                elements: Elements::NONE,
                time: Time {
                    after: None,
                    before: None,
                },
                content_timestamp: None,
                paths: &views,
                truncated: false,
                order: Order::Coherent,
                signature_timestamp: false,
                signature_timestamps: &[],
                claimed_signing_time: None,
                utc: None,
                changes: Changes::NotApplicable,
                now,
            };
            let own = past(Catalogue::VALUE, named, issuer, &paths, catalogue, memory).unwrap();
            let token = Token {
                ordinal: 0,
                generated: stamped,
                not_before: None,
                imprint: Hash::Sha384,
                current: Decision::Passed,
                covered: owned(memory, (0..covered).map(|n| Covered::Direct(Object(n)))),
                past: None,
            };
            let report = LongTerm {
                requirements: &requirements,
                anchors: &anchors,
                model: ValidityModel::Shell,
                catalogue,
                memory,
            }
            .validate(&facts, &own, &mut owned(memory, [token]))
            .unwrap();
            assert_eq!(Decision::from(report.current), refused);
            report.decision
        };
        assert_eq!(decide(&value, every), Decision::Passed);
        // The timestamp covers the value alone.
        assert_eq!(decide(&value, 1), refused);
        // The failure may be in a digest, which has no object.
        assert_eq!(decide(&[], every), refused);
    });
}
