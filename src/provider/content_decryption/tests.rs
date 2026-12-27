use std::vec::Vec;

use super::*;
use crate::provider::{ProviderCapability, default_provider};
use crate::xmlenc::{ChaChaParametersRef, DataEncryptionAlgorithm};

/// Hands out a ciphertext in pieces, another one from the second reading on if
/// there is one, and fails after `readable` pieces.
struct Pieces {
    readings: Vec<Vec<u8>>,
    claimed: u64,
    piece: usize,
    offset: usize,
    restarts: usize,
    readable: usize,
}

impl Pieces {
    fn new(ciphertext: &[u8], piece: usize) -> Self {
        Self {
            readings: vec![ciphertext.to_vec()],
            claimed: ciphertext.len() as u64,
            piece,
            offset: 0,
            restarts: 0,
            readable: usize::MAX,
        }
    }
}

impl StoredCiphertext for Pieces {
    fn length(&self) -> u64 {
        self.claimed
    }
    fn restart(&mut self) -> Result<(), ProviderError> {
        self.restarts += 1;
        self.offset = 0;
        Ok(())
    }
    fn next_piece(&mut self) -> Result<Option<&[u8]>, ProviderError> {
        self.readable = self
            .readable
            .checked_sub(1)
            .ok_or(ProviderError::LentStorage)?;
        let reading = &self.readings[(self.restarts - 1).min(self.readings.len() - 1)];
        let rest = &reading[self.offset..];
        if rest.is_empty() {
            return Ok(None);
        }
        let piece = &rest[..rest.len().min(self.piece)];
        self.offset += piece.len();
        Ok(Some(piece))
    }
}

/// Takes at most `room` bytes.
struct Workspace {
    bytes: Vec<u8>,
    room: usize,
}

impl Workspace {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            room: usize::MAX,
        }
    }
}

impl PlaintextWorkspace for Workspace {
    fn write(&mut self, plaintext: &[u8]) -> Result<(), ProviderError> {
        if plaintext.len() > self.room - self.bytes.len() {
            return Err(ProviderError::LentStorage);
        }
        self.bytes.extend_from_slice(plaintext);
        Ok(())
    }
}

const NONCE: [u8; 12] = [5; 12];

fn parameters(algorithm: DataEncryptionAlgorithm) -> Option<ChaChaParametersRef<'static>> {
    let (counter, aad) = match algorithm {
        DataEncryptionAlgorithm::ChaCha20 => (Some([1, 0, 0, 0]), None),
        DataEncryptionAlgorithm::ChaCha20Poly1305 => (None, Some("beside")),
        _ => return None,
    };
    Some(ChaChaParametersRef {
        nonce: Some(&NONCE),
        counter,
        aad,
    })
}

const AUTHENTICATED: [DataEncryptionAlgorithm; 3] = [
    DataEncryptionAlgorithm::Aes128Gcm,
    DataEncryptionAlgorithm::Aes256Gcm,
    DataEncryptionAlgorithm::ChaCha20Poly1305,
];

fn algorithms() -> Vec<DataEncryptionAlgorithm> {
    use DataEncryptionAlgorithm as Algorithm;
    let mut all = vec![
        Algorithm::ChaCha20,
        Algorithm::Aes128Cbc,
        Algorithm::Aes256Cbc,
        Algorithm::Camellia128Cbc,
        Algorithm::Camellia192Cbc,
        Algorithm::Camellia256Cbc,
        #[cfg(feature = "legacy-algorithms")]
        Algorithm::Aes192Gcm,
        #[cfg(feature = "legacy-algorithms")]
        Algorithm::Aes192Cbc,
        #[cfg(feature = "legacy-algorithms")]
        Algorithm::TripleDesCbc,
    ];
    all.extend(AUTHENTICATED);
    all
}

fn key(algorithm: DataEncryptionAlgorithm) -> Vec<u8> {
    // Parts that differ, which Triple DES asks for.
    (1..).take(algorithm.key_len()).collect()
}

fn encrypted(algorithm: DataEncryptionAlgorithm, plaintext: &[u8]) -> Vec<u8> {
    default_provider()
        .encrypt_data_with_parameters(algorithm, &key(algorithm), plaintext, parameters(algorithm))
        .expect("the fixture encrypts")
}

fn decrypt(
    algorithm: DataEncryptionAlgorithm,
    ciphertext: &mut Pieces,
    plaintext: &mut Workspace,
) -> Result<(), ProviderError> {
    default_provider().decrypt_stored(
        algorithm,
        &key(algorithm),
        parameters(algorithm),
        ciphertext,
        plaintext,
    )
}

/// Every algorithm the provider names gives the plaintext it was given, on
/// both sides of a block and of a piece of the output.
#[test]
fn every_algorithm_decrypts_in_any_pieces() {
    for algorithm in algorithms() {
        assert!(default_provider().supports(ProviderCapability::IncrementalDecryption(algorithm)));
        for length in [0, 1, 7, 8, 15, 16, 17, 4096, 4097, 9000] {
            let content: Vec<u8> = (0..=250).cycle().take(length).collect();
            let ciphertext = encrypted(algorithm, &content);
            for piece in [1, 7, 16, 4096, usize::MAX] {
                let mut made = Workspace::new();
                decrypt(algorithm, &mut Pieces::new(&ciphertext, piece), &mut made)
                    .unwrap_or_else(|error| panic!("{algorithm:?} {length} {piece}: {error}"));
                assert_eq!(made.bytes, content, "{algorithm:?} {length} {piece}");
            }
        }
    }
}

/// No plaintext is made of a ciphertext that was not authenticated.
#[test]
fn a_wrong_tag_makes_no_plaintext() {
    for algorithm in AUTHENTICATED {
        let ciphertext = encrypted(algorithm, &[7; 5000]);
        for changed in [0, 20, ciphertext.len() - 17, ciphertext.len() - 1] {
            let mut ciphertext = ciphertext.clone();
            ciphertext[changed] ^= 1;
            let mut made = Workspace::new();
            let error = decrypt(algorithm, &mut Pieces::new(&ciphertext, 100), &mut made)
                .expect_err("the ciphertext was changed");
            assert!(
                matches!(error, ProviderError::AuthenticationFailed),
                "{error:?}"
            );
            assert_eq!(made.bytes, b"", "{algorithm:?}");
        }
    }
}

/// A ciphertext that is another one when the plaintext is made of it is
/// refused, whether its bytes or its length changed.
#[test]
fn a_changed_second_reading_is_refused() {
    for algorithm in AUTHENTICATED {
        let ciphertext = encrypted(algorithm, &[7; 5000]);
        let mut other = ciphertext.clone();
        other[3000] ^= 1;
        let shorter = ciphertext[1..].to_vec();
        let longer = [&ciphertext[..], b"x"].concat();
        for second in [other, shorter, longer, Vec::new()] {
            let mut pieces = Pieces::new(&ciphertext, 100);
            pieces.readings.push(second);
            decrypt(algorithm, &mut pieces, &mut Workspace::new())
                .expect_err("the second reading differs");
        }
    }
}

/// A ciphertext too short for its frame, or of another length than it claims,
/// is refused and not indexed out of range.
#[test]
fn wrong_lengths_are_refused() {
    for algorithm in algorithms() {
        let whole = encrypted(algorithm, &[7; 40]);
        let raw = algorithm == DataEncryptionAlgorithm::ChaCha20;
        for length in 0..whole.len() {
            let mut made = Workspace::new();
            let outcome = decrypt(algorithm, &mut Pieces::new(&whole[..length], 5), &mut made);
            // Padding is no authentication, and a stream has none either.
            let cbc = algorithm.uri().ends_with("cbc") && made.bytes.len() < 40;
            assert!(raw || cbc || outcome.is_err(), "{algorithm:?} {length}");
        }
        for claimed in [whole.len() as u64 - 8, whole.len() as u64 + 16, 0] {
            let mut pieces = Pieces::new(&whole, 5);
            pieces.claimed = claimed;
            decrypt(algorithm, &mut pieces, &mut Workspace::new())
                .expect_err("the length is another one");
        }
    }
}

/// A failure of what was lent ends the decryption at once and stays what it
/// is.
#[test]
fn failures_of_the_storage_are_passed_on() {
    for algorithm in algorithms() {
        let ciphertext = encrypted(algorithm, &[7; 5000]);
        for readable in [0, 3, 40] {
            let mut pieces = Pieces::new(&ciphertext, 100);
            pieces.readable = readable;
            let error = decrypt(algorithm, &mut pieces, &mut Workspace::new());
            assert!(
                matches!(error, Err(ProviderError::LentStorage)),
                "{algorithm:?} {error:?}"
            );
        }
        let mut made = Workspace::new();
        made.room = 4500;
        let error = decrypt(algorithm, &mut Pieces::new(&ciphertext, 100), &mut made);
        assert!(
            matches!(error, Err(ProviderError::LentStorage)),
            "{algorithm:?} {error:?}"
        );
    }
}

/// A key that never leaves its device is refused, not asked for its octets.
#[cfg(feature = "xml-backend-xmloxide")]
#[test]
fn an_opaque_key_is_refused() {
    use std::sync::Arc;

    use crate::provider::{
        ContentDecryptionKey, CryptoProvider, ProviderBinding, RecoveredContentKey,
    };

    struct Device(ProviderBinding);
    impl ContentDecryptionKey for Device {
        fn provider_binding(&self) -> &ProviderBinding {
            &self.0
        }
        fn key_len(&self) -> usize {
            16
        }
        fn decrypt_with_provider(
            &self,
            _provider: &dyn CryptoProvider,
            _algorithm: DataEncryptionAlgorithm,
            _ciphertext: &[u8],
        ) -> Result<Vec<u8>, ProviderError> {
            panic!("the ciphertext is not in memory")
        }
    }
    let error = RecoveredContentKey::opaque(Arc::new(Device(ProviderBinding::default())))
        .decrypt_stored(
            default_provider(),
            DataEncryptionAlgorithm::Aes128Gcm,
            None,
            &mut Pieces::new(&[0; 40], 5),
            &mut Workspace::new(),
        )
        .expect_err("the key stays where it is");
    assert!(
        matches!(error, ProviderError::Unsupported { .. }),
        "{error:?}"
    );
}
