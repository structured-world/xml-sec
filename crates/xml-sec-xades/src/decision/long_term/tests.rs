use super::{Catalogue, LongTerm, Record, Token, data, past};
use crate::decision::TrustedAnchor;
use crate::decision::catalogue::{Distinct, Placed, distinct};
use crate::decision::chains::{
    ChainFacts, History, MemberRecords, PathFacts, Retry, Route, SignedSource, validity,
};
use alloc::sync::Arc;
use structured_asn1::Parser;
use structured_asn1::memory::{Memory, MemoryAccount, OwnedVec};
use structured_ltv::pki::status::{ExpiryEvidence, Status};
use structured_ltv::validation::long_term::{Covered, Decision, Object, ValidityModel};
use structured_ltv::validation::{
    Anchor, Chain, Changes, Constraints, Context, Custom, Elements, Facts, Family, Format, Hash,
    HashRule, Material, Order, Recognition, Requirements, RevocationRetry, Scheme, SchemeRule,
    SubIndication, Time, Value,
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
        let read = |base: Option<SignedSource<'_>>| {
            let record = Record {
                source: signed(1, issuer, RSA_2048),
                base,
                issued: at(1_700_000_000),
                fresh_before: None,
                revoked: None,
            };
            data(&[record], catalogue, memory).unwrap()
        };

        let short = Scheme {
            bits: 1024,
            ..RSA_2048
        };
        let found = read(Some(signed(0, root, short)));
        let delta = found[0].view();
        let base = delta.base.expect("the delta keeps its complete CRL");
        assert_eq!(base.object, catalogue.source(0));
        assert_eq!(delta.object, catalogue.source(1));
        assert_ne!(base.issuer, delta.issuer);
        // Each is judged by the key that signed it.
        for (crypto, object, scheme) in [
            (base.crypto, base.object, short),
            (delta.crypto, delta.object, RSA_2048),
        ] {
            let [crypto] = crypto else {
                panic!("one signature: {crypto:?}");
            };
            assert_eq!(crypto.object, object);
            assert_eq!(crypto.material.scheme, Some(scheme));
        }
        assert!(read(None)[0].view().base.is_none());
        assert_eq!(read(Some(signed(0, unknown, RSA_2048))).len(), 0);
    });
}

/// The source at `position`, signed with the `key` of `signer`.
fn signed<'d>(position: usize, signer: &'d Certificate<'d>, key: Scheme) -> SignedSource<'d> {
    SignedSource {
        position,
        signer,
        material: Material {
            hash: None,
            scheme: Some(key),
        },
    }
}

const RSA_2048: Scheme = Scheme {
    family: Family::RsaPkcs1,
    bits: 2048,
    exponent_bits: Some(17),
    subgroup_bits: None,
};

/// One accepted chain of `target` below the first anchor, with a clear status
/// `root` signed: the position of its source and the end of its freshness.
fn one_chain<'d>(
    memory: &Memory,
    target: &'d Certificate<'d>,
    root: &'d Certificate<'d>,
    (source, fresh_before): (usize, Option<Instant>),
) -> ChainFacts<'d> {
    let source = signed(source, root, RSA_2048);
    let record = Record {
        source,
        base: None,
        issued: at(1_789_000_000),
        fresh_before,
        revoked: None,
    };
    let member = MemberRecords {
        certificate: target,
        records: owned(memory, [record]),
    };
    ChainFacts {
        chain: Chain::Valid,
        rejection: None,
        route: Route {
            anchor: 0,
            certificates: owned(memory, []),
            checked_at: None,
        },
        signer_status: Status::NotRevoked {
            basis: 0,
            later: None,
        },
        expiry_evidence: ExpiryEvidence::Unestablished,
        statuses: owned(memory, []),
        materials: owned(memory, [source.material; 2]),
        relied: owned(memory, [source]),
        issuers: owned(memory, []),
        retry: None,
        history: Some(History {
            validity: validity(target),
            members: owned(memory, [member]),
        }),
    }
}

/// The paths of `target` over `chains`.
fn paths<'d>(chains: OwnedVec<ChainFacts<'d>>, target: &Certificate<'_>) -> PathFacts<'d> {
    PathFacts {
        chains,
        validity: validity(target),
        truncated: false,
    }
}

/// The value of every signature here.
const VALUE: [Material; 1] = [Material {
    hash: None,
    scheme: Some(RSA_2048),
}];

/// The decision now and the final one on a signature by `target` with one
/// timestamp of an earlier time over the first `covered` objects. RSA is
/// admitted up to `until`, and `named` is what of its use can be proven. Of
/// the two anchors the second is not recognized.
fn decide(
    memory: &Memory,
    catalogue: &Catalogue<'_>,
    target: &Certificate<'_>,
    paths: &PathFacts<'_>,
    until: Option<Instant>,
    (named, covered): (&[Material], usize),
) -> (Decision, Decision) {
    let hashes = [Hash::Sha256, Hash::Sha384].map(|hash| HashRule { hash, until: None });
    let schemes = [SchemeRule {
        family: Family::RsaPkcs1,
        min_bits: 2048,
        min_subgroup_bits: 0,
        until,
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
    let anchors = [
        (Recognition::Recognized, true),
        (Recognition::NotRecognized, false),
    ]
    .map(|(recognition, recognized_in_past)| TrustedAnchor {
        certificate: ROOT,
        recognition: Anchor {
            current: recognition,
            over_interval: recognition,
        },
        recognized_in_past,
        sunset: None,
    });
    let now = at(1_800_000_000);
    let views = paths.views(&anchors, memory).unwrap();
    let deciding = paths
        .deciding(&views, requirements.crypto, now, memory)
        .unwrap();
    let facts = Facts {
        format: Format::Conformant,
        context: Context::Ready,
        signer: Some(deciding.signer),
        references: &[],
        value: Value::Verified,
        materials: &VALUE,
        signed_attribute_materials: &[],
        elements: Elements::NONE,
        time: Time {
            after: None,
            before: None,
        },
        content_timestamp: None,
        paths: deciding.paths,
        truncated: false,
        order: Order::Coherent,
        signature_timestamp: false,
        signature_timestamps: &[],
        claimed_signing_time: None,
        utc: None,
        changes: Changes::NotApplicable,
        now,
    };
    let chain = deciding.position;
    let value = Catalogue::VALUE;
    let own = past(value, named, target, paths, chain, catalogue, memory).unwrap();
    let token = Token {
        ordinal: 0,
        generated: at(1_790_000_000),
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
    (Decision::from(report.current), report.decision)
}

#[test]
fn an_algorithm_that_ended_after_the_signature_was_proven_does_not_refuse_it() {
    // §5.6.2.4.4 step 4: RSA of this size ended after the timestamp and
    // before the validation. It is used in the value and in the certificate,
    // so the timestamp has to cover both, and both have to be named.
    let refused = Decision::Finding(SubIndication::CryptoConstraintsFailureNoPoe);
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let every = catalogue.count();
        let decided = |named: &[Material], covered: usize| {
            let chains = owned(memory, [one_chain(memory, issuer, root, (0, None))]);
            let paths = paths(chains, issuer);
            let ended = Some(at(1_795_000_000));
            let (now, last) = decide(memory, catalogue, issuer, &paths, ended, (named, covered));
            assert_eq!(now, refused);
            last
        };
        assert_eq!(decided(&VALUE, every), Decision::Passed);
        // The timestamp covers the value alone.
        assert_eq!(decided(&VALUE, 1), refused);
        // The failure may be in a digest, which has no object.
        assert_eq!(decided(&[], every), refused);
    });
}

#[test]
fn a_status_signed_with_a_short_key_proves_nothing_at_any_time() {
    // §5.5.4 step 10 refuses it now, and §5.6.2.2.4 step 2(d) judges the
    // status by the constraints too: this key was never long enough.
    let refused = Decision::Finding(SubIndication::CryptoConstraintsFailureNoPoe);
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let decided = |bits| {
            let key = Scheme { bits, ..RSA_2048 };
            let source = signed(0, root, key);
            let mut chain = one_chain(memory, issuer, root, (0, None));
            chain.materials = owned(memory, [VALUE[0], source.material]);
            chain.relied = owned(memory, [source]);
            let history = chain.history.as_mut().unwrap();
            history.members[0].records[0].source = source;
            let paths = paths(owned(memory, [chain]), issuer);
            let every = (&VALUE[..], catalogue.count());
            decide(memory, catalogue, issuer, &paths, None, every)
        };
        assert_eq!(decided(2048), (Decision::Passed, Decision::Passed));
        assert_eq!(decided(1024), (refused, refused));
    });
}

#[test]
fn a_chain_that_is_no_candidate_in_the_past_leaves_the_others_provable() {
    // §5.6.2.1 takes no chain to an anchor not recognized for the past, so
    // that one of its keys was never long enough refuses nothing: only what
    // a candidate rests on has to be proven (§5.6.2.4.4 step 4).
    let short = Material {
        hash: None,
        scheme: Some(Scheme {
            bits: 1024,
            ..RSA_2048
        }),
    };
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let decided = |anchor| {
            let mut other = one_chain(memory, issuer, root, (0, None));
            other.route.anchor = anchor;
            other.materials = owned(memory, [short]);
            let chains = [other, one_chain(memory, issuer, root, (0, None))];
            let paths = paths(owned(memory, chains), issuer);
            let ended = Some(at(1_795_000_000));
            let every = (&VALUE[..], catalogue.count());
            decide(memory, catalogue, issuer, &paths, ended, every)
        };
        let refused = Decision::Finding(SubIndication::CryptoConstraintsFailureNoPoe);
        assert_eq!(decided(1), (refused, Decision::Passed));
        // One to a recognized anchor may be what the constraints refused.
        assert_eq!(decided(0), (refused, refused));
    });
}

#[test]
fn a_decision_on_no_past_chain_keeps_the_status_data_of_the_signer() {
    // §5.6.2.4.4 step 1 asks for it whatever the current process ended on:
    // no chain at all, or one that was never valid and has no past.
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let lost = ChainFacts {
            chain: Chain::GeneralFailure,
            history: None,
            ..one_chain(memory, issuer, root, (1, None))
        };
        let chains = owned(memory, [lost, one_chain(memory, issuer, root, (0, None))]);
        let paths = paths(chains, issuer);
        for deciding in [None, Some(0), Some(1)] {
            let value = Catalogue::VALUE;
            let own = past(value, &VALUE, issuer, &paths, deciding, catalogue, memory).unwrap();
            let members = &own.chains[own.status_chain].members;
            let of_signer = &members.last().unwrap().data;
            assert_eq!(of_signer.len(), 1, "{deciding:?}");
        }
    });
}

#[test]
fn the_signer_has_the_status_of_the_chain_that_was_decided_on() {
    // §5.2.6.4 step 4 checks the signer's revocation within one prospective
    // chain, so what a chain establishes says nothing on another, whichever
    // was found first.
    use Status::{HeldOrRevoked, NoEvidence, Unknown};
    let clear = Status::NotRevoked {
        basis: 0,
        later: None,
    };
    let failed = SubIndication::CertificateChainGeneralFailure;
    let untrusted = SubIndication::NoCertificateChainFoundNoPoe;
    let held = SubIndication::Custom(Custom::RevocationHeldOrRevoked);
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let decided = |chains: [(usize, Status); 2]| {
            let chains = chains.map(|(anchor, signer_status)| {
                let mut chain = one_chain(memory, issuer, root, (0, None));
                chain.route.anchor = anchor;
                chain.signer_status = signer_status;
                chain
            });
            let paths = paths(owned(memory, chains), issuer);
            let every = (&VALUE[..], catalogue.count());
            decide(memory, catalogue, issuer, &paths, None, every).0
        };
        // One chain has no usable status, and another has a good one.
        for silent in [NoEvidence, Unknown { basis: 0 }] {
            assert_eq!(decided([(0, silent), (0, clear)]), Decision::Passed);
            assert_eq!(decided([(0, clear), (0, silent)]), Decision::Passed);
        }
        // The good status is that of a chain to an anchor not recognized. The
        // finding is that of the last chain tried.
        let finding = Decision::Finding;
        assert_eq!(decided([(1, clear), (0, NoEvidence)]), finding(failed));
        assert_eq!(decided([(0, NoEvidence), (1, clear)]), finding(untrusted));
        // A signer that is not good on a chain that holds is not looked for on
        // another.
        let negative = HeldOrRevoked { basis: 0 };
        assert_eq!(decided([(0, negative), (0, clear)]), finding(held));
    });
}

#[test]
fn a_stale_status_is_checked_again_on_the_chain_that_was_decided_on() {
    // §5.6.2.4.4 step 5: the status went stale between the timestamp and the
    // validation. An earlier chain that does not hold now reads the signer's
    // status from another source, which says nothing of the stale one.
    let stale = Some(at(1_795_000_000));
    let later = Decision::Finding(SubIndication::TryLater);
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let decided = |of_signer| {
            let refused = ChainFacts {
                chain: Chain::GeneralFailure,
                ..one_chain(memory, issuer, root, (1, None))
            };
            let chain = ChainFacts {
                retry: Some(Retry {
                    when: RevocationRetry::Freshness {
                        fresh_before: stale,
                        retry_at: None,
                    },
                    source: 0,
                    of_signer,
                }),
                signer_status: Status::NotFresh { basis: 0 },
                ..one_chain(memory, issuer, root, (0, stale))
            };
            let chains = owned(memory, [refused, chain]);
            let paths = paths(chains, issuer);
            let every = (&VALUE[..], catalogue.count());
            let (now, last) = decide(memory, catalogue, issuer, &paths, None, every);
            assert_eq!(now, later);
            last
        };
        assert_eq!(decided(true), Decision::Passed);
        // That step is about the signer's own status: where an authority's is
        // stale, a source both are read from recovers nothing.
        assert_eq!(decided(false), later);
    });
}
