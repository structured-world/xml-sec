//! An application that verifies JWS signatures with AWS-LC. Of the SDK it
//! takes the JWS adapter alone: no XML package, no built-in provider.

mod aws_lc;

use std::sync::Arc;

use aws_lc::AwsLc;
use structured_jades::{Detached, Document, Failure, Payload, Resolver};
use structured_signature::jws::{JwsProvider, JwsProviderError};
use structured_signature::{Memory, MemoryAccount, Work};

/// None of these signatures refers to data elsewhere.
struct Nothing;

impl Resolver for Nothing {
    type Error = core::convert::Infallible;

    fn object<W: Work>(&self, _: &str, _: &W) -> Result<Option<&[u8]>, Self::Error> {
        Ok(None)
    }
}

/// Whether the compact JWS of `input` and `signature` verifies.
fn verify(
    input: &str,
    signature: &[u8],
    crypto: &JwsProvider<AwsLc>,
) -> Result<bool, JwsProviderError<aws_lc::Fault>> {
    let signature = structured_base64::URL_SAFE_NO_PAD
        .encode(signature)
        .expect("a short signature");
    let text = format!("{input}.{signature}");
    let work = Memory::new(Arc::new(MemoryAccount::new(1 << 20, 1 << 24)));
    let document = Document::read(&text, Payload::Attached, &work).expect("a compact JWS");
    let detached = Detached {
        bytes: None,
        resolver: &Nothing,
        http: None,
    };
    let signer = document.signature(0).expect("one signature");
    match signer.verify(None, &detached, crypto) {
        Ok(verified) => {
            assert!(verified.certificate_bound());
            Ok(verified.signature_valid())
        }
        Err(Failure::Crypto(error)) => Err(error),
        Err(other) => panic!("{other:?}"),
    }
}

fn main() {
    let documents = std::env::args()
        .nth(1)
        .expect("the directory of the signatures");
    let read = |name: &str| std::fs::read(format!("{documents}/{name}")).expect("a fixture");
    let input = |name: &str| String::from_utf8(read(name)).expect("text");
    for provider in [AwsLc::default(), AwsLc::over_raw_input()] {
        let crypto = JwsProvider::new(provider);
        let (signed, signature) = (input("RS256.input"), read("RS256.sig"));
        assert!(verify(&signed, &signature, &crypto).expect("RS256 is available"));

        // The payload of another signature under the header of this one.
        let (header, _) = signed.rsplit_once('.').expect("header and payload");
        let other = input("RS384.input");
        let (_, payload) = other.rsplit_once('.').expect("header and payload");
        let changed = format!("{header}.{payload}");
        assert!(!verify(&changed, &signature, &crypto).expect("RS256 is available"));

        // AwsLc does not implement Ed25519, and nothing else is asked for it.
        let refused = verify(&input("Ed25519.input"), &read("Ed25519.sig"), &crypto);
        assert!(matches!(refused, Err(JwsProviderError::Unsupported)));
        assert_eq!(crypto.provider().verified(), 2);
    }
    println!("JWS signatures are verified by the provider of the application");
}
