//! JWS signatures checked by the provider an application selected for CMS.
//!
//! `structured-jades` reads JSON Web Signatures and asks a cryptographic
//! provider for every digest and signature. [`JwsProvider`], which comes from
//! it, makes that provider of any `SignatureProvider` of `structured-cms`, so
//! one provider, with its policy and its rules for keys, answers for both
//! formats. Whether an algorithm is permitted and available is decided before
//! signed content is read, and no other provider is tried.
//!
//! | `alg` | Signature | Key |
//! | --- | --- | --- |
//! | `RS256`, `RS384`, `RS512` | RSASSA-PKCS1-v1_5 | `rsaEncryption` |
//! | `PS256`, `PS384`, `PS512` | RSASSA-PSS, salt as long as the digest | `rsaEncryption`, or `id-RSASSA-PSS` whose restrictions admit it |
//! | `ES256`, `ES384`, `ES512` | ECDSA | P-256, P-384, P-521 |
//! | `Ed25519`, `EdDSA` | Ed25519, by a provider that takes raw input | Ed25519 |
//!
//! # Examples
//!
//! The provider and the policy of `xml-sec`, which check its XML and CMS
//! signatures too:
//!
//! ```
//! use structured_signature::jws::JwsProvider;
//! use xml_sec::policy::VerificationPolicy;
//! use xml_sec::provider::RustCryptoProvider;
//! use xml_sec::xmldsig::cms::CmsProvider;
//!
//! let policy = VerificationPolicy::default();
//! let crypto = JwsProvider::new(CmsProvider::new(&RustCryptoProvider, &policy));
//! // signature.verify(None, &detached, &crypto)?
//! # let _ = crypto;
//! ```

pub use structured_jades::{JwsProvider, JwsProviderError};
