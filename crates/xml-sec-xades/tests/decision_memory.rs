#![cfg(feature = "produce")]
//! A decision reserves the space for the cause of one unread part before the
//! cause arises, so two of them are never allocated on that one reservation.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};

use structured_asn1::memory::{Memory, MemoryAccount};
use structured_pkix::temporal::{Instant, LeapTable};
use structured_xades::prepare;
use xml_sec::XmlDocument;
use xml_sec::policy::{VerificationPolicy, XadesSyntax};
use xml_sec::xmldsig::{
    HmacSigningKey, HmacVerificationKey, SignContext, VerificationRequest, VerifyContext,
    with_verified_request,
};
use xml_sec_xades::{Conditions, ValidationConstraints, ValidationError, ValidationPolicy, decide};

/// Counts the live blocks of one size, and how many there are as each of the
/// first two is taken.
struct Watching;

static SIZE: AtomicUsize = AtomicUsize::new(usize::MAX);
static LIVE: AtomicIsize = AtomicIsize::new(0);
static TAKEN: AtomicUsize = AtomicUsize::new(0);
static LIVE_AS_TAKEN: [AtomicIsize; 2] = [AtomicIsize::new(0), AtomicIsize::new(0)];

fn taken(size: usize) {
    if size == SIZE.load(Ordering::Relaxed) {
        let live = LIVE.fetch_add(1, Ordering::Relaxed) + 1;
        let position = TAKEN.fetch_add(1, Ordering::Relaxed);
        if let Some(entry) = LIVE_AS_TAKEN.get(position) {
            entry.store(live, Ordering::Relaxed);
        }
    }
}

fn freed(size: usize) {
    if size == SIZE.load(Ordering::Relaxed) {
        LIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

// SAFETY: every call forwards to the system allocator with the caller's
// layout; only the counters are added.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        taken(layout.size());
        // SAFETY: forwarded unchanged from the caller's contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        freed(layout.size());
        // SAFETY: forwarded unchanged from the caller's contract.
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        taken(new_size);
        freed(layout.size());
        // SAFETY: forwarded unchanged from the caller's contract.
        unsafe { System.realloc(pointer, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

/// A signature over its own signed properties, which hold text where only
/// elements may be.
const TEMPLATE: &str = r##"<r xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><data Id="data"/><ds:Signature Id="sig"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/><ds:Reference URI="#data"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference><ds:Reference URI="#signed" Type="http://uri.etsi.org/01903#SignedProperties"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:Object><xades:QualifyingProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#" Target="#sig"><xades:SignedProperties Id="signed"><xades:SignedSignatureProperties>text</xades:SignedSignatureProperties></xades:SignedProperties></xades:QualifyingProperties></ds:Object></ds:Signature></r>"##;

/// The size of the one cause in the decision over `document`, which reads in
/// no vocabulary. Blocks of the size `watched` are counted meanwhile.
fn cause_size(document: &XmlDocument, watched: usize) -> usize {
    let policy = Arc::new(VerificationPolicy {
        xades_syntax: XadesSyntax::WithHistoricalVocabularies,
        ..VerificationPolicy::default()
    });
    let policy = ValidationPolicy::new(policy, ValidationConstraints::default());
    let key = HmacVerificationKey::new(vec![0x61; 32]).expect("an HMAC key");
    let context = VerifyContext::new()
        .shared_policy(Arc::clone(policy.verification()))
        .key(&key);
    let account = Memory::new(Arc::new(MemoryAccount::new(1 << 25, 1 << 31)));
    let utc = LeapTable::new(-2_208_988_800, 4_102_444_800, &[]).expect("UTC coverage");
    let conditions = Conditions {
        now: Instant::new(1_800_000_000, 0).expect("a whole second"),
        utc: &utc,
        anchors: &[],
        certificates: &[],
        accuracies: &[],
        responders: &[],
        crls: &[],
        responses: &[],
    };
    let request = VerificationRequest::default();
    with_verified_request(document, &context, &request, &account, |session| {
        let signature = session.evidence().signatures()[0].identity();
        SIZE.store(watched, Ordering::Relaxed);
        let size = decide(&session, signature, &policy, &conditions, |found| {
            let [part] = found.unread_parts() else {
                panic!("{:?}", found.unread_parts());
            };
            assert_eq!(part.node(), signature);
            match part.cause() {
                ValidationError::Prepare(cause)
                    if matches!(**cause, prepare::Error::Property(_)) =>
                {
                    size_of_val(&**cause)
                }
                other => panic!("{other:?}"),
            }
        });
        SIZE.store(usize::MAX, Ordering::Relaxed);
        Ok(size.expect("the decision completes"))
    })
    .expect("the signature is processed as XMLDSig")
}

#[test]
fn the_causes_of_two_vocabularies_are_not_allocated_together() {
    // The properties read neither by EN 319 132-1 nor by the older profile
    // with the same names. The first refusal is the one kept: it is the first
    // block of its size, and the second when it is boxed again. The box it came
    // in has to be gone by then.
    let key = HmacSigningKey::new(vec![0x61; 32]).expect("an HMAC key");
    let signed = SignContext::new(&key)
        .sign_template(TEMPLATE)
        .expect("the template signs")
        .output;
    let document = XmlDocument::parse(&signed).expect("signed XML parses");
    let size = cause_size(&document, usize::MAX);
    assert_eq!(cause_size(&document, size), size);
    let live = LIVE_AS_TAKEN
        .each_ref()
        .map(|live| live.load(Ordering::Relaxed));
    assert_eq!(live, [1, 1]);
}
