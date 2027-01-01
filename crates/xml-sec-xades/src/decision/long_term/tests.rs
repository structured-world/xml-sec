use super::{Catalogue, LongTerm, Record, Token, data, past, relied_crypto};
use crate::decision::TrustedAnchor;
use crate::decision::catalogue::{Distinct, Placed, distinct};
use crate::decision::chains::{
    ChainFacts, Delegation, History, MemberRecords, PathFacts, Retry, Route, SignedSource, validity,
};
use crate::decision::material::IssuedMaterial;
use alloc::sync::Arc;
use structured_asn1::Parser;
use structured_asn1::memory::{Memory, MemoryAccount, OwnedVec};
use structured_ltv::pki::status::{ExpiryEvidence, Status};
use structured_ltv::validation::long_term::{
    Covered, CryptoObject, Decision, Horizon, Object, ValidityModel,
};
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
                is_partial: false,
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
        material: made_by(key),
        delegation: None,
    }
}

/// What a signature made with `key` and no hash to judge rests on.
fn made_by(key: Scheme) -> IssuedMaterial {
    IssuedMaterial {
        hashes: [None, None],
        scheme: key,
    }
}

#[test]
fn a_status_keeps_the_limit_of_a_signer_on_a_path_of_its_own() {
    // §5.6.2.2.4 step 2(d) and NOTE 5: a signer that is not on the chain is
    // trusted no longer than its own path holds, so the status has to be
    // proven by that time, and so has each of the two lists of a delta. The
    // signature on the signer's certificate is relied on with the status.
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let until = at(1_750_000_000);
        let apart = |position, signer| SignedSource {
            delegation: Some(Delegation {
                until,
                material: made_by(RSA_2048),
            }),
            ..signed(position, signer, RSA_2048)
        };
        for (source, base, limits) in [
            (
                signed(1, issuer, RSA_2048),
                signed(0, root, RSA_2048),
                [false, false],
            ),
            (apart(1, issuer), signed(0, root, RSA_2048), [true, false]),
            (signed(1, issuer, RSA_2048), apart(0, root), [false, true]),
        ] {
            let record = Record {
                source,
                base: Some(base),
                issued: at(1_700_000_000),
                fresh_before: None,
                revoked: None,
                is_partial: false,
            };
            let found = data(&[record], catalogue, memory).unwrap();
            let delta = found[0].view();
            let complete = delta.base.unwrap();
            assert_eq!(
                [delta.delegated, complete.delegated],
                limits.map(|has| has.then_some(Horizon::Through(until)))
            );
            let objects = |crypto: &[CryptoObject]| -> Vec<Object> {
                crypto.iter().map(|used| used.object).collect()
            };
            let certificate = |signer| catalogue.certificate(signer, memory).unwrap().unwrap().0;
            let signers = [(&source, delta.crypto), (&base, complete.crypto)];
            for ((source, crypto), has) in signers.into_iter().zip(limits) {
                let mut expected = vec![catalogue.source(source.position)];
                expected.extend(has.then(|| certificate(source.signer)));
                assert_eq!(objects(crypto), expected);
                let relied = relied_crypto(source, catalogue, memory).unwrap();
                assert_eq!(objects(&relied), expected);
            }
        }
    });
}

#[test]
fn a_status_proven_after_the_path_of_its_signer_ended_is_not_used() {
    // The chain of the target holds all along. The token is of a time between
    // the end of the signer's own path and that of the chain, or before both.
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let decided = |until| {
            let mut chain = one_chain(memory, issuer, root, (0, None));
            let source = &mut chain.history.as_mut().unwrap().members[0].records[0].source;
            source.delegation = Some(Delegation {
                until: at(until),
                material: made_by(RSA_2048),
            });
            let paths = paths(owned(memory, [chain]), issuer);
            let ended = Some(at(1_795_000_000));
            let every = (&VALUE[..], catalogue.count());
            decide(memory, catalogue, issuer, &paths, ended, every).1
        };
        assert_eq!(decided(1_790_000_001), Decision::Passed);
        assert_ne!(decided(1_789_999_999), Decision::Passed);
    });
}

#[test]
fn a_list_for_some_reasons_alone_clears_nothing_in_the_past() {
    // RFC 5280 §6.3.3: a CRL for some of the reasons leaves the others
    // undetermined. Two of them may clear a certificate together now; taken
    // alone, either would clear it for reasons it says nothing of.
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let record = |position, is_partial| Record {
            source: signed(position, root, RSA_2048),
            base: None,
            issued: at(1_789_000_000),
            fresh_before: None,
            revoked: None,
            is_partial,
        };
        let parts = [record(0, true), record(1, true)];
        assert_eq!(data(&parts, catalogue, memory).unwrap().len(), 0);
        let found = data(&[record(0, true), record(1, false)], catalogue, memory).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].view().object, catalogue.source(1));

        // So what the two say now is not proven for an earlier time.
        let ended = Some(at(1_795_000_000));
        let decided = |records: [Record<'_>; 2]| {
            let mut chain = one_chain(memory, issuer, root, (0, None));
            chain.history.as_mut().unwrap().members[0].records = owned(memory, records);
            let paths = paths(owned(memory, [chain]), issuer);
            let every = (&VALUE[..], catalogue.count());
            decide(memory, catalogue, issuer, &paths, ended, every).1
        };
        assert_eq!(
            decided([record(0, false), record(1, true)]),
            Decision::Passed
        );
        assert_ne!(decided(parts), Decision::Passed);
    });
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
        is_partial: false,
    };
    let member = MemberRecords {
        certificate: target,
        material: made_by(RSA_2048),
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
        materials: owned(memory, [VALUE[0]; 2]),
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
            chain.materials = owned(memory, VALUE.into_iter().chain(source.material.materials()));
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
    let short = made_by(Scheme {
        bits: 1024,
        ..RSA_2048
    });
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let decided = |anchor| {
            let mut other = one_chain(memory, issuer, root, (0, None));
            other.route.anchor = anchor;
            other.materials = owned(memory, short.materials());
            other.history.as_mut().unwrap().members[0].material = short;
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
fn the_status_data_of_the_signer_is_that_of_the_chain_decided_on_alone() {
    // A chain that was never valid has no past, and then there is none: what
    // the next one says of the signer was read for another path.
    with_catalogue(|memory, [issuer, root, _], catalogue| {
        let lost = ChainFacts {
            chain: Chain::GeneralFailure,
            history: None,
            ..one_chain(memory, issuer, root, (1, None))
        };
        let chains = owned(memory, [lost, one_chain(memory, issuer, root, (0, None))]);
        let paths = paths(chains, issuer);
        for (deciding, chain) in [(None, None), (Some(0), None), (Some(1), Some(0))] {
            let value = Catalogue::VALUE;
            let own = past(value, &VALUE, issuer, &paths, deciding, catalogue, memory).unwrap();
            assert_eq!(own.chains.len(), 1);
            assert_eq!(own.status_chain, chain, "{deciding:?}");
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
        // Step 4(b) and (c) end the search where the signer is determined to be
        // revoked or on hold. That it is one of the two determines neither, and
        // step 4(e) goes on to the next chain.
        let either = HeldOrRevoked { basis: 0 };
        assert_eq!(decided([(0, either), (0, clear)]), Decision::Passed);
        assert_eq!(decided([(0, clear), (0, either)]), Decision::Passed);
        assert_eq!(decided([(0, either), (0, either)]), finding(held));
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
