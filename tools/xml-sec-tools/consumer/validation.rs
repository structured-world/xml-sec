//! An application whose only dependency is the signature SDK. One function
//! validates every kind of document. Its argument is the directory of the
//! signatures.

use std::path::Path;
use std::sync::Arc;

use structured_signature::{
    Baseline, Decision, Detached, Level, Memory, MemoryAccount, Object, ObjectState, PolicyProfile,
    Report, RustCryptoProvider, Trust, TrustAnchor, Utc, Validator,
};

/// Inside the validity of every certificate of the signatures.
const AT: i64 = 1_800_000_000;

fn read(directory: &Path, name: &str) -> Vec<u8> {
    let path = directory.join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn validate(validator: &Validator, document: &[u8], detached: &[Detached<'_>]) -> Report {
    let account = Memory::new(Arc::new(MemoryAccount::new(1 << 26, 1 << 31)));
    validator
        .validate(document)
        .at(AT)
        .with_detached(detached)
        .execute(&account)
        .expect("the validation completes")
}

fn main() {
    let directory = std::env::args().nth(1).expect("the directory");
    let directory = Path::new(&directory);
    let utc = Utc::new(0, 4_102_444_800, Vec::new()).expect("a period");
    let trust = Trust::new(vec![TrustAnchor::always(read(directory, "root.der"))], utc);
    let validator =
        Validator::new(RustCryptoProvider, PolicyProfile::Xades, trust).expect("a validator");

    for (name, level) in [("b-lt.xml", Level::Lt), ("b-lta.xml", Level::Lta)] {
        let report = validate(&validator, &read(directory, name), &[]);
        let [signature] = report.signatures() else {
            panic!("{name}: {report:?}");
        };
        assert_eq!(signature.decision(), Decision::Passed, "{name}");
        assert_eq!(signature.baseline(), Baseline::Achieved(level), "{name}");
    }

    let parallel = validate(&validator, &read(directory, "b-t-parallel.xml"), &[]);
    assert_eq!(parallel.signatures().len(), 2);
    let countersigned = validate(&validator, &read(directory, "b-lt-countersigned.xml"), &[]);
    assert_eq!(countersigned.signatures()[1].countersigns(), Some(true));

    let document = read(directory, "b-lt-detached.xml");
    let object = read(directory, "detached.txt");
    let state = |objects: &[Detached<'_>]| {
        let report = validate(&validator, &document, objects);
        let covered = &report.signatures()[0].covered()[0];
        assert!(matches!(&covered.object, Object::Detached(name) if &**name == "detached.txt"));
        covered.state
    };
    assert_eq!(state(&[]), ObjectState::Missing);
    assert_eq!(
        state(&[Detached {
            name: "detached.txt",
            bytes: &object,
        }]),
        ObjectState::Intact
    );
    println!("one call: attached, detached, parallel and countersigned signatures");
}
