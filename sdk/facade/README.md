# signature-sdk

Validate a signed document with one call. The answer says, for every signature
in it:

- what the signature covers, and whether each object is intact, changed or
  missing;
- whether it is valid by the process of ETSI EN 319 102-1, and at which stage
  that was decided;
- its baseline level, from B-B to B-LTA;
- its timestamps, the time it is proven to have existed at, and its archive
  protection;
- the certificate paths to your trust anchors with every revocation status;
- what was missing, so that you can supply it and ask again.

This version reads XML documents: `XAdES` in every baseline level, the older
`XAdES` vocabularies a policy admits, and plain XML signatures.

## Use

```toml
[dependencies]
signature-sdk = "0.1"
```

```rust,no_run
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use signature_sdk::{
    Detached, Indication, Memory, MemoryAccount, PolicyProfile, RustCryptoProvider, Trust,
    TrustAnchor, Utc, Validator,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The certificates you trust, and the period your leap second table covers.
    let anchor = TrustAnchor::always(std::fs::read("root.der")?);
    let utc = Utc::new(1_483_228_800, 1_830_297_600, Vec::new())?;
    let validator = Validator::new(
        RustCryptoProvider,
        PolicyProfile::Xades,
        Trust::new(vec![anchor], utc),
    )?;

    // What one operation may use: bytes of memory and units of work.
    let account = Memory::new(Arc::new(MemoryAccount::new(64 << 20, 1 << 32)));
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let contract = std::fs::read("contract.xml")?;
    let annex = std::fs::read("annex.pdf")?;

    let report = validator
        .validate(&contract)
        .at(i64::try_from(now)?)
        .with_detached(&[Detached { name: "annex.pdf", bytes: &annex }])
        .execute(&account)?;

    for signature in report.signatures() {
        println!("{:?}", signature.baseline());
        for covered in signature.covered() {
            println!("  {:?}: {:?}", covered.object, covered.state);
        }
        if signature.indication() != Indication::TotalPassed {
            println!("  not accepted: {:?}", signature.decision());
            for missing in signature.missing() {
                println!("  missing: {missing:?}");
            }
        }
    }
    Ok(())
}
```

`with_detached`, `with_evidence`, `as_format` and `cancelled_by` are optional.

## Read the answer

A signature can be valid and still not be what you need. Check these apart:

| Question | Read |
| --- | --- |
| Is it valid? | `indication()`, and `decision()` for the reason |
| Is what I rely on signed? | `covered()`: the object, how much of it, and its state |
| Is every signature valid? | each of `signatures()`; there is no answer for all of them together |
| Does the document have signatures at all? | `signatures()` is empty when it has none |
| Did a countersignature sign the signature around it? | `countersigns()` |
| Does it have the level my rules require? | `baseline()`; a signature of any level can still be invalid |
| Is it a qualified signature? | `qualification()`: not evaluated by this version |

An invalid signature is an answer, not an `Error`. An `Error` says why there is
no answer:

| Error | Meaning |
| --- | --- |
| `UnknownFormat` | no format reads the document; it is not known to be unsigned |
| `Ambiguous` | more than one format reads it; select one with `as_format` |
| `NotThisFormat`, `FormatUnavailable` | the selected format does not fit, or is not there |
| `Unreadable` | it looks like a format and does not read as it, or exceeds the policy's limits |
| `Resource` | an account is used up: the same document can complete on a larger one |
| `Cancelled` | you cancelled it |
| `Incomplete` | a check could not run: the cryptographic provider failed, a signature exceeds a limit of the policy, or evidence you supplied cannot be used |
| `Invalid` | the configuration or the request contradicts itself |

A document is read as one format. When its validation fails, no other format
is tried.

## Trust, time and evidence

- Nothing is fetched and no clock is read. You pass the time, the trust
  anchors, and any certificates, CRLs and OCSP responses beyond those in the
  document. Evidence you add proves nothing by itself: it is checked as the
  document's own is.
- `Utc` states the leap seconds you know and the period you know them for. A
  timestamp outside that period proves no time.
- A `PolicyProfile` says which algorithms, keys, transforms and older
  vocabularies are admitted, in the evidence too: `Xades` and `XadesExtended`
  do not use an OCSP response that identifies its certificate by a SHA-1 hash,
  `XadesConformant` does. `Constraints` add the greatest age of a revocation
  status and the greatest delay of a timestamp. Without them, a status is fresh
  for the period its issuer states.
- The signer's certificate has to be in the signature's `KeyInfo`, or be named
  there and supplied.

## Limits of one operation

`execute` runs on the account you pass, and the report stays on it. Two costs
are bounded apart from it, by limits of the policy: reading the XML tree, and
certificate processing, which opens an account of its own. The memory of one
operation can therefore exceed your account by those limits.

## Other formats and providers

A crate that implements `contracts::Format` adds a format with
`Validator::with_format`. `xades::Xades` takes a policy of your own instead of
a profile. Without the `rustcrypto` feature you pass your own `CryptoProvider`.

| Feature | Default | Effect |
| --- | --- | --- |
| `std` | yes | the standard library; without it the crate needs `alloc` only |
| `xades` | yes | the `XAdES` and XML signature format |
| `rustcrypto` | yes | the built-in cryptographic provider |
| `xslt` | no | XSLT transforms of signed objects, where the policy admits them |

## License

Apache-2.0
