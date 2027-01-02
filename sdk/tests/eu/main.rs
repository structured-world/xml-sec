//! The EU lists of trusted lists over a scheme of the test's own: every list
//! is complete and signed, and every refusal is the one its cause has.
#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a fixture that fails is a test failure"
)]

mod content;
mod lists;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use lists::{FIRST, LOTL, List, NATIONAL, Operator, Pointer, SECOND, THIRD};
use structured_signature::eu::{
    Accepted, Authority, Availability, Generation, Importer, Lotl, Refusal, Request, Update,
    UpdateError,
};
use structured_signature::format::Operation;
use structured_signature::trusted_list::{Freshness, TrustedList};
use structured_signature::{
    Decision, Detached, Error, Memory, MemoryAccount, MemoryError, PolicyProfile,
    RustCryptoProvider, SubIndication, Utc,
};
use xml_sec_xades::DataObject;

/// 2027-01-15: after the issue of every list, before its next update.
pub(crate) const AT: i64 = 1_800_000_000;
/// Three years later.
const LATER: i64 = AT + 94_608_000;

const JOURNAL: &str = "https://journal.example/2019/oj";
const NEW_JOURNAL: &str = "https://journal.example/2026/oj";
const LOCATION: &str = "https://lists.example/lotl.xml";
const PIVOT_1: &str = "https://lists.example/lotl-pivot-1.xml";
const PIVOT_2: &str = "https://lists.example/lotl-pivot-2.xml";

pub(crate) fn account() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 28, usize::MAX)))
}

fn utc() -> Utc {
    Utc::new(-2_208_988_800, 4_102_444_800, Vec::new()).expect("a period")
}

fn authority(signers: &[&Operator]) -> Authority {
    Authority {
        publication: JOURNAL.into(),
        location: LOCATION.into(),
        certificates: signers
            .iter()
            .map(|operator| operator.certificate.to_vec())
            .collect(),
    }
}

/// A LOTL at [`LOCATION`] that names `information` and its own `signers`.
fn lotl(number: u32, information: &[&str], signers: &[&Operator]) -> List {
    let signers: Vec<_> = signers.iter().map(|each| each.certificate).collect();
    let mut list = List::lotl(number, LOCATION, &signers);
    list.information = information.iter().map(|uri| (*uri).to_owned()).collect();
    list
}

/// What an application has: an importer, an authority and a clock.
struct World {
    importer: Importer,
    authority: Authority,
    utc: Utc,
    at: i64,
    accepted: Vec<Accepted>,
}

impl World {
    fn new(signers: &[&Operator]) -> Self {
        let importer = Importer::new(RustCryptoProvider, PolicyProfile::Xades);
        Self {
            importer: importer.expect("the profile"),
            authority: authority(signers),
            utc: utc(),
            at: AT,
            accepted: Vec::new(),
        }
    }

    fn open<'w>(
        &'w self,
        bytes: &[u8],
        previous: Option<&'w Generation>,
    ) -> Result<Lotl<'w>, UpdateError> {
        let request = Request {
            authority: &self.authority,
            at: self.at,
            utc: &self.utc,
            previous,
            accepted: &self.accepted,
        };
        let account = account();
        self.importer
            .open(bytes, request, &Operation::new(&account, None))
    }

    /// Authenticate `bytes` with `publications`.
    fn update<'w>(
        &'w self,
        bytes: &[u8],
        publications: &[(&str, &[u8])],
        previous: Option<&'w Generation>,
    ) -> Result<Update<'w>, UpdateError> {
        let publications: Vec<_> = publications
            .iter()
            .map(|(name, bytes)| Detached { name, bytes })
            .collect();
        let account = account();
        self.open(bytes, previous)?
            .authenticate(&publications, &Operation::new(&account, None))
    }

    /// The generation of `bytes` with these national lists.
    fn generation(
        &self,
        bytes: &[u8],
        lists: &[(&str, &[u8])],
        previous: Option<&Generation>,
    ) -> Generation {
        let mut update = self.update(bytes, &[], previous).expect("the LOTL");
        for (territory, bytes) in lists {
            admit(&mut update, territory, bytes).expect("the list");
        }
        update.finish()
    }
}

fn admit(update: &mut Update<'_>, territory: &str, bytes: &[u8]) -> Result<(), UpdateError> {
    update.admit(territory, bytes, &Operation::new(&account(), None))
}

/// The location and the reason of a refusal.
fn refused<T>(result: Result<T, UpdateError>) -> (String, Refusal) {
    match result {
        Err(UpdateError::Refused { location, reason }) => (location, reason),
        Err(error) => panic!("stopped: {error}"),
        Ok(_) => panic!("accepted"),
    }
}

fn listed<'g>(generation: &'g Generation, territory: &str) -> &'g TrustedList {
    match generation.list(territory) {
        Some(Availability::Listed(list)) => list,
        other => panic!("{territory}: {other:?}"),
    }
}

/// A LOTL signed by [`FIRST`] that points to the lists of two territories,
/// both signed by [`SECOND`].
fn scheme(number: u32) -> List {
    let mut list = lotl(number, &[JOURNAL], &[&FIRST]);
    for territory in ["AA", "BB"] {
        let pointer = Pointer::national(territory, &[SECOND.certificate]);
        list.pointers.push(pointer);
    }
    list
}

#[test]
fn a_lotl_signed_by_the_authority_needs_nothing_else() {
    let world = World::new(&[&FIRST]);
    let bytes = scheme(7).signed(&FIRST);
    let opened = world.open(&bytes, None).expect("the LOTL reads");
    assert_eq!(opened.needed().count(), 0);

    let update = world.update(&bytes, &[], None).expect("authentic");
    let territories: Vec<_> = update.pointers().map(|p| p.territory.as_deref()).collect();
    assert_eq!(territories, [Some("AA"), Some("BB")]);
    let generation = update.finish();
    assert_eq!(generation.lotl().sequence_number(), 7);
    assert_eq!(generation.lotl().signer(), FIRST.certificate);
    assert_eq!(generation.lotl().location(), LOCATION);
    assert_eq!(generation.pivots().count(), 0);
    assert_eq!(generation.next_authority(), world.authority);
    assert_eq!(generation.unconfirmed_publication(), None);
}

#[test]
fn the_files_of_the_example_application_are_what_their_names_say() {
    // The application outside the workspace has no means to sign, so it takes
    // these lists from files. RSASSA-PKCS1-v1_5 has one signature for each
    // input, which lets this test compare them, and write them when asked to.
    let moved = {
        let mut list = scheme(2);
        list.information.insert(0, PIVOT_1.to_owned());
        list.pointers[0].signers = vec![THIRD.certificate];
        list
    };
    let pivot = {
        let mut list = scheme(1);
        list.number = 2;
        list.pointers[0].signers.push(THIRD.certificate);
        list
    };
    // The signer of AA changes, and the LOTL moves. What is published for AA is
    // authentic by its new signer and older than the list before.
    let late = {
        let mut list = moved.clone();
        list.number = 3;
        list.pointers[0].location = "https://lists.example/lotl-3.xml".into();
        list.pointers[1].signers = vec![THIRD.certificate];
        list.pointers[1].location = "https://aa.example/aa-1.xml".into();
        list
    };
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/trusted-lists");
    for (name, made) in [
        ("journal.der", FIRST.certificate.to_vec()),
        ("lotl-1.xml", scheme(1).signed(&FIRST)),
        ("lotl-2.xml", moved.signed(&THIRD)),
        ("lotl-pivot-1.xml", pivot.signed(&FIRST)),
        ("lotl-3.xml", late.signed(&THIRD)),
        ("aa-1.xml", List::national("AA", 1).signed(&THIRD)),
        ("aa-2.xml", List::national("AA", 2).signed(&SECOND)),
        ("bb-1.xml", List::national("BB", 1).signed(&SECOND)),
    ] {
        let path = directory.join(name);
        if std::env::var_os("WRITE_FIXTURES").is_some() {
            std::fs::write(&path, &made).expect("the file is written");
        }
        let kept = std::fs::read(&path).expect("the file");
        assert!(kept == made, "{name}: run this test with WRITE_FIXTURES=1");
    }
}

#[test]
fn a_certificate_issued_by_an_authorized_one_is_not_authorized() {
    // TS 119 615 compares certificates. The Official Journal naming the CA of
    // the signer, by mistake or by design, authorizes none of its subjects.
    let mut world = World::new(&[]);
    world.authority.certificates = vec![FIRST.issuer.to_vec()];
    let bytes = scheme(1).signed(&FIRST);
    let (location, reason) = refused(world.update(&bytes, &[], None));
    assert_eq!(location, LOCATION);
    assert!(matches!(reason, Refusal::Signer { by } if by == JOURNAL));

    // The same for what a LOTL says of itself and of a national list.
    let world = World::new(&[&FIRST]);
    let own = List::lotl(1, LOCATION, &[FIRST.issuer]);
    let (_, reason) = refused(world.open(&own.signed(&FIRST), None));
    assert!(matches!(reason, Refusal::Signer { by } if by == LOCATION));
    let mut scheme = lotl(1, &[JOURNAL], &[&FIRST]);
    scheme
        .pointers
        .push(Pointer::national("AA", &[SECOND.issuer]));
    let scheme = scheme.signed(&FIRST);
    let mut update = world.update(&scheme, &[], None).expect("authentic");
    let list = List::national("AA", 1).signed(&SECOND);
    let (location, reason) = refused(admit(&mut update, "AA", &list));
    assert_eq!(location, "https://AA.example/list");
    assert!(matches!(reason, Refusal::Signer { by } if by == LOCATION));
}

#[test]
fn pivots_lead_from_the_authority_to_a_new_signer() {
    // FIRST → SECOND by pivot 1, SECOND → THIRD by pivot 2.
    let world = World::new(&[&FIRST]);
    let pivot_1 = lotl(10, &[JOURNAL], &[&FIRST, &SECOND]).signed(&FIRST);
    let pivot_2 = lotl(20, &[PIVOT_1, JOURNAL], &[&SECOND, &THIRD]).signed(&SECOND);
    let current = lotl(30, &[PIVOT_2, PIVOT_1, JOURNAL], &[&THIRD]).signed(&THIRD);

    let opened = world.open(&current, None).expect("the LOTL reads");
    assert_eq!(opened.needed().collect::<Vec<_>>(), [PIVOT_2, PIVOT_1]);

    let publications = [(PIVOT_1, &*pivot_1), (PIVOT_2, &*pivot_2)];
    let update = world.update(&current, &publications, None);
    let generation = update.expect("authentic").finish();
    let pivots: Vec<_> = generation.pivots().map(TrustedList::location).collect();
    assert_eq!(pivots, [PIVOT_2, PIVOT_1]);

    // Without the pivots, or with one of them missing, nothing is accepted.
    let (location, reason) = refused(world.update(&current, &publications[1..], None));
    assert_eq!(location, PIVOT_1);
    assert!(matches!(reason, Refusal::NotSupplied));
    let direct = lotl(30, &[JOURNAL], &[&THIRD]).signed(&THIRD);
    let (_, reason) = refused(world.update(&direct, &[], None));
    assert!(matches!(reason, Refusal::Signer { by } if by == JOURNAL));
}

#[test]
fn a_pivot_that_does_not_name_the_next_signer_breaks_the_chain() {
    let world = World::new(&[&FIRST]);
    let current = lotl(30, &[PIVOT_1, JOURNAL], &[&THIRD]).signed(&THIRD);
    let pivot = lotl(10, &[JOURNAL], &[&FIRST, &SECOND]).signed(&FIRST);
    let (location, reason) = refused(world.update(&current, &[(PIVOT_1, &pivot)], None));
    assert_eq!(location, LOCATION);
    assert!(matches!(reason, Refusal::Signer { by } if by == PIVOT_1));

    // One that signs with a certificate it does not name itself.
    let pivot = lotl(10, &[JOURNAL], &[&THIRD]).signed(&FIRST);
    let (location, reason) = refused(world.update(&current, &[(PIVOT_1, &pivot)], None));
    assert_eq!(location, PIVOT_1);
    assert!(matches!(reason, Refusal::Signer { by } if by == PIVOT_1));

    // One the Official Journal does not vouch for.
    let pivot = lotl(10, &[JOURNAL], &[&SECOND, &THIRD]).signed(&SECOND);
    let (location, reason) = refused(world.update(&current, &[(PIVOT_1, &pivot)], None));
    assert_eq!(location, PIVOT_1);
    assert!(matches!(reason, Refusal::Signer { by } if by == JOURNAL));
}

#[test]
fn either_publication_authenticates_during_a_transition() {
    // PRO-4.1.4-17: the new publication names the signers of the pivot after
    // it, so the next update starts from there.
    let pivot_1 = lotl(10, &[JOURNAL], &[&FIRST, &SECOND]).signed(&FIRST);
    let information = [
        NEW_JOURNAL,
        PIVOT_1,
        JOURNAL,
        "https://lists.example/about.html",
    ];
    let current = lotl(30, &information, &[&SECOND]).signed(&SECOND);
    let world = World::new(&[&FIRST]);
    let opened = world.open(&current, None).expect("the LOTL reads");
    assert_eq!(opened.needed().collect::<Vec<_>>(), [PIVOT_1]);
    let update = world.update(&current, &[(PIVOT_1, &pivot_1)], None);
    let generation = update.expect("authentic").finish();
    let next = generation.next_authority();
    assert_eq!(next.publication, NEW_JOURNAL);
    assert_eq!(next.certificates, [FIRST.certificate, SECOND.certificate]);
    assert_eq!(generation.unconfirmed_publication(), None);

    // The adopted authority needs no pivot, here or once the old ones go.
    let mut world = world;
    world.authority = next;
    world.update(&current, &[], None).expect("authentic");
    let later = lotl(31, &[NEW_JOURNAL], &[&SECOND]).signed(&SECOND);
    world.update(&later, &[], None).expect("authentic");
}

#[test]
fn a_new_publication_without_a_pivot_is_left_to_people() {
    let world = World::new(&[&FIRST]);
    let bytes = lotl(30, &[NEW_JOURNAL, JOURNAL], &[&FIRST]).signed(&FIRST);
    let generation = world.update(&bytes, &[], None).expect("authentic").finish();
    assert_eq!(generation.unconfirmed_publication(), Some(NEW_JOURNAL));
    assert_eq!(generation.next_authority(), world.authority);

    // A LOTL that names only the new one does not start from the old one.
    let bytes = lotl(31, &[NEW_JOURNAL], &[&FIRST]).signed(&FIRST);
    let (_, reason) = refused(world.open(&bytes, None));
    assert!(matches!(reason, Refusal::Publication(named) if named == JOURNAL));
}

#[test]
fn a_lotl_that_moved_has_to_be_the_same_at_both_places() {
    // PRO-4.1.4-05, and -16 for the next update.
    const NEW: &str = "https://new.example/lotl";
    let world = World::new(&[&FIRST]);
    let mut list = lotl(5, &[JOURNAL], &[&FIRST]);
    list.pointers[0].location = NEW.into();
    let bytes = list.signed(&FIRST);
    let opened = world.open(&bytes, None).expect("the LOTL reads");
    assert_eq!(opened.needed().collect::<Vec<_>>(), [NEW]);

    let (location, reason) = refused(world.update(&bytes, &[], None));
    assert_eq!(location, NEW);
    assert!(matches!(reason, Refusal::NotSupplied));
    list.number = 6;
    let other = list.signed(&FIRST);
    let (location, reason) = refused(world.update(&bytes, &[(NEW, &other)], None));
    assert_eq!(location, NEW);
    assert!(matches!(reason, Refusal::Conflict));

    let update = world.update(&bytes, &[(NEW, &bytes)], None);
    let next = update.expect("authentic").finish().next_authority();
    assert_eq!(next.location, NEW);
    assert_eq!(next.publication, JOURNAL);
}

#[test]
fn two_sources_of_one_publication_must_not_differ() {
    let world = World::new(&[&FIRST]);
    let pivot = lotl(10, &[JOURNAL], &[&FIRST, &SECOND]);
    let (one, other) = (pivot.signed(&FIRST), {
        let mut other = pivot.clone();
        other.number = 11;
        other.signed(&FIRST)
    });
    let current = lotl(30, &[PIVOT_1, JOURNAL], &[&SECOND]).signed(&SECOND);
    let (location, reason) =
        refused(world.update(&current, &[(PIVOT_1, &one), (PIVOT_1, &other)], None));
    assert_eq!(location, PIVOT_1);
    assert!(matches!(reason, Refusal::Conflict));
    let same = [(PIVOT_1, &*one), (PIVOT_1, &*one)];
    world.update(&current, &same, None).expect("no conflict");
}

#[test]
fn an_expired_lotl_is_refused_and_an_expired_national_list_says_so() {
    // PRO-4.1.4-13 against the warning of §4.2.
    let mut world = World::new(&[&FIRST]);
    let bytes = scheme(1).signed(&FIRST);
    world.at = LATER;
    let (_, reason) = refused(world.open(&bytes, None));
    assert!(matches!(reason, Refusal::Expired));

    world.at = AT;
    let mut expired = List::national("AA", 1);
    expired.next_update = Some("2027-01-02T00:00:00Z");
    let mut closed = List::national("BB", 1);
    closed.next_update = None;
    let lists = [
        ("AA", &*expired.signed(&SECOND)),
        ("BB", &*closed.signed(&SECOND)),
    ];
    let generation = world.generation(&bytes, &lists, None);
    let now = generation.lotl().issued();
    let (expired, closed) = (listed(&generation, "AA"), listed(&generation, "BB"));
    // Judged at the time asked about, and the due instant is not past yet.
    assert_eq!(expired.freshness(now), Freshness::Current);
    let due = expired.next_update().expect("a next update");
    assert_eq!(expired.freshness(due), Freshness::Current);
    let at = generation.lotl().next_update().expect("a next update");
    assert_eq!(expired.freshness(at), Freshness::Expired);
    assert_eq!(closed.freshness(at), Freshness::Closed);
}

#[test]
fn nothing_older_than_the_active_generation_is_accepted() {
    let world = World::new(&[&FIRST]);
    let national = List::national("AA", 5).signed(&SECOND);
    let active = world.generation(&scheme(10).signed(&FIRST), &[("AA", &national)], None);

    let (_, reason) = refused(world.update(&scheme(9).signed(&FIRST), &[], Some(&active)));
    assert!(matches!(
        reason,
        Refusal::Rollback {
            active: 10,
            offered: 9
        }
    ));
    // The same number with other content is no new release either.
    let mut other = scheme(10);
    other.pointers.pop();
    let (_, reason) = refused(world.update(&other.signed(&FIRST), &[], Some(&active)));
    assert!(matches!(reason, Refusal::Conflict));

    let mut update = world
        .update(&scheme(11).signed(&FIRST), &[], Some(&active))
        .expect("newer");
    let older = List::national("AA", 4).signed(&SECOND);
    let (_, reason) = refused(admit(&mut update, "AA", &older));
    assert!(matches!(
        reason,
        Refusal::Rollback {
            active: 5,
            offered: 4
        }
    ));
    let mut other = List::national("AA", 5);
    other.next_update = None;
    let (_, reason) = refused(admit(&mut update, "AA", &other.signed(&SECOND)));
    assert!(matches!(reason, Refusal::Conflict));
    // A refusal leaves the accepted list, whose bytes are still the ones it had.
    let digest = *listed(&active, "AA").sha256();
    let next = update.finish();
    assert_eq!(*listed(&next, "AA").sha256(), digest);
}

#[test]
fn a_refused_or_absent_list_leaves_the_accepted_one() {
    let world = World::new(&[&FIRST]);
    let first = List::national("AA", 1).signed(&SECOND);
    let active = world.generation(&scheme(1).signed(&FIRST), &[("AA", &first)], None);
    assert!(matches!(active.list("BB"), Some(Availability::Absent)));
    assert!(active.list("CC").is_none());

    // The same LOTL again, one broken list, one new one.
    let bytes = scheme(1).signed(&FIRST);
    let mut update = world
        .update(&bytes, &[], Some(&active))
        .expect("the same LOTL");
    let (_, reason) = refused(admit(&mut update, "AA", b"<html/>"));
    assert!(matches!(reason, Refusal::SignatureForm));
    let second = List::national("BB", 1).signed(&SECOND);
    admit(&mut update, "BB", &second).expect("the list");
    let next = update.finish();
    assert!(std::ptr::eq(listed(&active, "AA"), listed(&next, "AA")));
    assert_eq!(listed(&next, "BB").sequence_number(), 1);
    // The active generation is as it was.
    assert!(matches!(active.list("BB"), Some(Availability::Absent)));
}

#[test]
fn a_list_keeps_its_place_only_while_its_signer_is_named() {
    let world = World::new(&[&FIRST]);
    let list = List::national("AA", 3).signed(&SECOND);
    let active = world.generation(&scheme(1).signed(&FIRST), &[("AA", &list)], None);

    let mut replaced = scheme(2);
    replaced.pointers[1].signers = vec![THIRD.certificate];
    let replaced = replaced.signed(&FIRST);
    let mut update = world
        .update(&replaced, &[], Some(&active))
        .expect("authentic");
    // The unchanged bytes do not come back by being supplied again.
    let (_, reason) = refused(admit(&mut update, "AA", &list));
    assert!(matches!(reason, Refusal::Signer { .. }));
    // Nor does the new signer go below the number that was accepted.
    let older = List::national("AA", 2).signed(&THIRD);
    let (_, reason) = refused(admit(&mut update, "AA", &older));
    assert!(matches!(reason, Refusal::Rollback { .. }));
    let next = update.finish();
    assert!(matches!(next.list("AA"), Some(Availability::Unauthorized)));

    let mut update = world
        .update(&replaced, &[], Some(&next))
        .expect("authentic");
    let newer = List::national("AA", 4).signed(&THIRD);
    admit(&mut update, "AA", &newer).expect("the list");
    assert_eq!(listed(&update.finish(), "AA").signer(), THIRD.certificate);
}

#[test]
fn a_territory_that_comes_back_does_not_go_below_what_was_accepted() {
    let world = World::new(&[&FIRST]);
    let list = List::national("AA", 5).signed(&SECOND);
    let active = world.generation(&scheme(1).signed(&FIRST), &[("AA", &list)], None);
    let mut gone = scheme(2);
    gone.pointers.remove(1);
    let gone = world.generation(&gone.signed(&FIRST), &[], Some(&active));
    assert!(gone.list("AA").is_none());

    let back = scheme(3).signed(&FIRST);
    let mut update = world.update(&back, &[], Some(&gone)).expect("authentic");
    let older = List::national("AA", 4).signed(&SECOND);
    let (_, reason) = refused(admit(&mut update, "AA", &older));
    assert!(matches!(
        reason,
        Refusal::Rollback {
            active: 5,
            offered: 4
        }
    ));
    admit(&mut update, "AA", &list).expect("the same list");
    assert_eq!(listed(&update.finish(), "AA").sequence_number(), 5);
}

#[test]
fn a_rebuilt_generation_bounds_lists_that_are_no_longer_in_use() {
    // The signer of AA changed before its new list was there, and the
    // application restarts in between.
    let mut world = World::new(&[&FIRST]);
    let list = List::national("AA", 5).signed(&SECOND);
    let before = world.generation(&scheme(1).signed(&FIRST), &[("AA", &list)], None);
    let mut replaced = scheme(2);
    replaced.pointers[1].signers = vec![THIRD.certificate];
    let replaced = replaced.signed(&FIRST);
    let active = world.generation(&replaced, &[], Some(&before));
    let accepted = active.accepted().to_vec();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].territory, "AA");
    assert_eq!(accepted[0].sequence_number, 5);
    assert_eq!(accepted[0].sha256, *listed(&before, "AA").sha256());

    let older = List::national("AA", 4).signed(&THIRD);
    // As a generation of the past it is not bound by what came later.
    world.generation(&replaced, &[("AA", &older)], None);
    world.accepted.clone_from(&accepted);
    let rebuilt = world.generation(&replaced, &[], None);
    assert!(matches!(
        rebuilt.list("AA"),
        Some(Availability::Unauthorized)
    ));
    assert!(matches!(rebuilt.list("BB"), Some(Availability::Absent)));
    assert_eq!(rebuilt.accepted(), accepted);

    // It holds for the rebuilding itself and for what follows it.
    world.accepted.clear();
    for previous in [None, Some(&rebuilt)] {
        if previous.is_none() {
            world.accepted.clone_from(&accepted);
        }
        let mut update = world.update(&replaced, &[], previous).expect("authentic");
        let (_, reason) = refused(admit(&mut update, "AA", &older));
        assert!(matches!(
            reason,
            Refusal::Rollback {
                active: 5,
                offered: 4
            }
        ));
        let other = List::national("AA", 5).signed(&THIRD);
        let (_, reason) = refused(admit(&mut update, "AA", &other));
        assert!(matches!(reason, Refusal::Conflict));
        let newer = List::national("AA", 6).signed(&THIRD);
        admit(&mut update, "AA", &newer).expect("the list");
        assert_eq!(update.finish().accepted()[0].sequence_number, 6);
    }

    // The newer one counts, whichever of the two says it.
    let next = List::national("AA", 6).signed(&THIRD);
    let next = world.generation(&replaced, &[("AA", &next)], Some(&rebuilt));
    world.accepted = accepted;
    let again = world.generation(&replaced, &[], Some(&next));
    assert_eq!(again.accepted(), next.accepted());
}

#[test]
fn only_one_machine_readable_pointer_names_a_list() {
    let world = World::new(&[&FIRST]);
    let mut list = scheme(1);
    // The same list for people is no second source.
    let mut printed = list.pointers[1].clone();
    printed.media_type = "application/pdf";
    printed.location = "https://aa.example/list.pdf".into();
    printed.signers = vec![THIRD.certificate];
    list.pointers.insert(1, printed);
    // Two lists for one territory are.
    let mut second = Pointer::national("BB", &[THIRD.certificate]);
    second.location = "https://bb.example/other".into();
    list.pointers.push(second);
    let bytes = list.signed(&FIRST);
    let mut update = world.update(&bytes, &[], None).expect("authentic");
    admit(&mut update, "AA", &List::national("AA", 1).signed(&SECOND)).expect("the list");
    for (territory, signer) in [("BB", &SECOND), ("CC", &SECOND), ("EU", &FIRST)] {
        let list = List::national("BB", 1).signed(signer);
        let (location, reason) = refused(admit(&mut update, territory, &list));
        assert_eq!(location, territory);
        assert!(matches!(reason, Refusal::NotListed));
    }
}

#[test]
fn a_list_has_to_be_the_one_its_place_is_for() {
    let world = World::new(&[&FIRST]);
    let bytes = scheme(1).signed(&FIRST);
    let mut update = world.update(&bytes, &[], None).expect("authentic");
    let another = |update: &mut Update<'_>, list: &List| {
        let (_, reason) = refused(admit(update, "AA", &list.signed(&SECOND)));
        reason
    };
    let territory = List::national("BB", 1);
    assert!(matches!(
        another(&mut update, &territory),
        Refusal::AnotherList
    ));
    let mut kind = List::national("AA", 1);
    kind.type_uri = LOTL;
    assert!(matches!(another(&mut update, &kind), Refusal::AnotherList));
    for version in [4, 7] {
        let mut list = List::national("AA", 1);
        list.version = version;
        let reason = another(&mut update, &list);
        assert!(matches!(reason, Refusal::Version(found) if found == u64::from(version)));
    }
    let mut older = List::national("AA", 1);
    older.version = 5;
    admit(&mut update, "AA", &older.signed(&SECOND)).expect("version 5");

    // A national list, signed by a certificate the authority names, is no LOTL.
    let mut posing = lotl(1, &[JOURNAL], &[&FIRST]);
    posing.type_uri = NATIONAL;
    let (_, reason) = refused(world.open(&posing.signed(&FIRST), None));
    assert!(matches!(reason, Refusal::AnotherList));
    posing.type_uri = LOTL;
    posing.pointers.clear();
    let (_, reason) = refused(world.open(&posing.signed(&FIRST), None));
    assert!(matches!(reason, Refusal::AnotherList));
}

#[test]
fn a_list_without_a_valid_signature_over_all_of_it_is_refused() {
    let world = World::new(&[&FIRST]);
    let list = scheme(1);
    let signed = String::from_utf8(list.signed(&FIRST)).expect("UTF-8");
    let decision = |bytes: &[u8]| match refused(world.open(bytes, None)) {
        (_, Refusal::Signature(decision)) => decision,
        (_, other) => panic!("{other:?}"),
    };
    let changed = signed.replace("City", "Town");
    assert_ne!(changed, signed);
    assert_eq!(
        decision(changed.as_bytes()),
        Decision::Finding(SubIndication::HashFailure)
    );

    let (_, reason) = refused(world.open(&list.unsigned(), None));
    assert!(matches!(reason, Refusal::SignatureForm));
    // Valid, by the right signer, in the right place, over something else.
    let object = DataObject::KeyInfo {
        mime_type: "text/xml",
    };
    let (_, reason) = refused(world.open(&list.signed_over(&FIRST, object), None));
    assert!(matches!(reason, Refusal::SignatureForm), "{reason:?}");
    // The signature of another place of the document is not that of the list.
    let wrapped = signed
        .replacen(
            "<TrustServiceStatusList ",
            "<wrap><TrustServiceStatusList ",
            1,
        )
        .replace(
            "</TrustServiceStatusList>",
            "</TrustServiceStatusList></wrap>",
        );
    let (_, reason) = refused(world.open(wrapped.as_bytes(), None));
    assert!(matches!(reason, Refusal::Malformed));
    for broken in [&signed.as_bytes()[..signed.len() / 2], b"", b"%PDF-1.7"] {
        let (_, reason) = refused(world.open(broken, None));
        assert!(matches!(reason, Refusal::Unreadable(_)), "{reason:?}");
    }
}

#[test]
fn an_operation_that_stops_says_nothing_and_can_be_repeated() {
    let world = World::new(&[&FIRST]);
    let bytes = scheme(1).signed(&FIRST);
    let list = List::national("AA", 1).signed(&SECOND);
    let mut update = world.update(&bytes, &[], None).expect("authentic");

    let cancelled = AtomicBool::new(true);
    let account = account();
    let stopped = update.admit("AA", &list, &Operation::new(&account, Some(&cancelled)));
    assert!(matches!(
        stopped,
        Err(UpdateError::Stopped(Error::Cancelled))
    ));
    // Also where nothing is left to verify: a LOTL without pivots, and the
    // bytes of a list that was admitted.
    let opened = world.open(&bytes, None).expect("the LOTL reads");
    let stopped = opened.authenticate(&[], &Operation::new(&account, Some(&cancelled)));
    assert!(matches!(
        stopped.map(|_| ()),
        Err(UpdateError::Stopped(Error::Cancelled))
    ));
    let active = world.generation(&bytes, &[("AA", &list)], None);
    let mut same = world.update(&bytes, &[], Some(&active)).expect("authentic");
    let stopped = same.admit("AA", &list, &Operation::new(&account, Some(&cancelled)));
    assert!(matches!(
        stopped,
        Err(UpdateError::Stopped(Error::Cancelled))
    ));
    // Wherever the account runs out, it is that and no finding.
    let mut stops = 0;
    for work in (0..).step_by(500) {
        let small = Memory::new(Arc::new(MemoryAccount::new(1 << 28, work)));
        match update.admit("AA", &list, &Operation::new(&small, None)) {
            Ok(()) => break,
            Err(UpdateError::Stopped(Error::Resource(MemoryError::WorkExceeded))) => stops += 1,
            Err(other) => panic!("{work}: {other:?}"),
        }
    }
    assert!(stops > 10, "{stops}");
    assert_eq!(listed(&update.finish(), "AA").sequence_number(), 1);
}

#[test]
fn kept_publications_rebuild_their_generation_at_its_time() {
    // A snapshot of the past stays selectable, and is no way back: with the
    // active generation the same publications are refused.
    let mut world = World::new(&[&FIRST]);
    let (old_lotl, old_list) = (
        scheme(1).signed(&FIRST),
        List::national("AA", 1).signed(&SECOND),
    );
    let old = world.generation(&old_lotl, &[("AA", &old_list)], None);
    let mut current = scheme(2);
    current.next_update = Some("2031-01-01T00:00:00Z");
    world.at = LATER;
    let active = world.generation(&current.signed(&FIRST), &[], Some(&old));

    let (_, reason) = refused(world.update(&old_lotl, &[], None));
    assert!(matches!(reason, Refusal::Expired));
    world.at = AT;
    let (_, reason) = refused(world.update(&old_lotl, &[], Some(&active)));
    assert!(matches!(reason, Refusal::Rollback { .. }));
    let rebuilt = world.generation(&old_lotl, &[("AA", &old_list)], None);
    assert_eq!(rebuilt.lotl().sha256(), old.lotl().sha256());
    assert_eq!(listed(&rebuilt, "AA").sha256(), listed(&old, "AA").sha256());
}
