# signature-sdk-xades

The XAdES and XML signature format of
[`signature-sdk`](https://docs.rs/signature-sdk). Applications use that crate;
use this one directly only to compose the format with a policy or a
cryptographic provider of your own:

```rust
use std::sync::Arc;
use signature_sdk_xades::{RustCryptoProvider, VerificationPolicy, Xades};

let policy = VerificationPolicy::default();
let format = Xades::with_policy(Arc::new(RustCryptoProvider), policy)?;
# let _: Xades = format;
# Ok::<(), signature_sdk_contracts::Error>(())
```

and give it to `Validator::with_format`.

The validation is that of [`xml-sec-xades`](https://docs.rs/xml-sec-xades).
This crate selects its inputs and copies its facts into the shared report.

## License

Apache-2.0
