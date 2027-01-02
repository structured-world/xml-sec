# structured-signature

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
structured-signature = "0.2"
```

```rust,no_run
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use structured_signature::{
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
    let account = Memory::new(Arc::new(MemoryAccount::new(64 << 20, 1 << 31)));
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
| Is what I rely on signed? | `covered()`: the object, how much of it, and its state. A `Part` names the element that was checked by its position, `(//*)[position]`, so that two parts are never mistaken for one. Comments are never covered. `Unchecked` is an object of an XML `Manifest` that your policy does not process: a valid signature says nothing about it |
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

- Nothing is fetched. You pass the time, the trust anchors, and any
  certificates, CRLs and OCSP responses beyond those in the document. Evidence
  you add proves nothing by itself: it is checked as the document's own is.
- The time you pass decides every question about the signature. The host clock
  is read for one thing only: a policy of your own that is authorized for a
  limited period is refused outside it, whatever time you validate for.
- `Utc` states the leap seconds you know and the period you know them for. A
  timestamp outside that period proves no time.
- A `PolicyProfile` says which algorithms, keys, transforms and older
  vocabularies are admitted, in the evidence too: `Xades` and `XadesExtended`
  do not use an OCSP response that identifies its certificate by a SHA-1 hash,
  `XadesConformant` does. `XadesPolicy::constraints` adds the greatest age of a
  revocation status and the greatest delay of a timestamp. Without them, a
  status is fresh for the period its issuer states.
- The signer's certificate has to be in the signature's `KeyInfo` or among the
  certificates you supply. A `XAdES` signature also says which certificate it
  is: one its signed properties do not confirm is not taken as the signer.

## EU trusted lists

The `eu-trusted-lists` feature authenticates the trusted lists of the member
states by ETSI TS 119 615: from the certificates the Official Journal
publishes, through the list of trusted lists (LOTL) and its pivots, to each
national list. The `eu` module has the example.

- You state the authority: the URL of the publication in the Official Journal,
  the location of the LOTL and the certificates. They are for people to obtain
  and check. This package has none built in.
- You fetch and store. `Lotl::needed` and `Update::pointers` say what to fetch,
  and every step takes bytes.
- An update makes a new `Generation` and changes nothing until you replace the
  old one. A list that is refused, missing or older leaves the one accepted
  before. The signer of that one still has to be named by the current LOTL.
- `next_authority` follows a new signer, a new location and a new publication
  that a pivot confirms. `unconfirmed_publication` names one that none does.
- Keep the publications, the authority, the time and `accepted()` of a
  generation, and the same steps rebuild it after a restart. `accepted()` is the
  newest list of each territory so far: pass it on, and nothing older follows,
  even where the signer changed. Without it, the steps rebuild a generation of
  the past to answer for that date.
- An expired LOTL is refused. An expired national list is accepted, and
  `freshness` says so: whether to rely on it is your decision.
- `TrustedList` has every provider, service, past status, qualifier and
  condition the list states. The signer of a list and the services in it are
  not trust anchors. This version does not derive anchors or a qualified
  status from them.

## Limits of one operation

`execute` runs on the account you pass, and the report stays on it. Two costs
are bounded apart from it, by limits of the policy: reading the XML tree, and
certificate processing, which opens an account of its own. The memory of one
operation can therefore exceed your account by those limits.

## Other formats and providers

Each signature format is a feature of this one package. A format of another
crate implements the traits of the `format` module, depends on this package
without its default features, and is added with `Validator::with_format`.

To change what the built-in format admits, start from the policy of a profile:

```rust
use std::sync::Arc;
use structured_signature::xades::{Xades, XadesPolicy};
use structured_signature::{PolicyProfile, RustCryptoProvider, Trust, Utc, Validator};

let mut policy = XadesPolicy::from_profile(&RustCryptoProvider, PolicyProfile::Xades)?;
policy.constraints.max_revocation_age_seconds = Some(24 * 60 * 60);

let trust = Trust::new(Vec::new(), Utc::new(1_483_228_800, 1_830_297_600, Vec::new())?);
let format = Xades::new(Arc::new(RustCryptoProvider), policy)?;
let validator: Validator = Validator::without_formats(trust).with_format(format)?;
# Ok::<(), structured_signature::Error>(())
```

Without the `rustcrypto` feature you pass your own `CryptoProvider`.

The `jws` feature has the cryptographic side of JWS signatures, and no XML
package. `jws::JwsProvider`, the one of `structured-jades`, checks them with any
provider that implements `SignatureProvider` of `structured-cms`: your own, or
that of `xml-sec` with its policy, through its `cms` feature. One provider and
one policy then answer for XML, CMS and JWS signatures alike. `Validator` does
not read JWS documents yet.

| Feature | Default | Effect |
| --- | --- | --- |
| `std` | yes | the standard library; without it the crate needs `alloc` only |
| `xades` | yes | the `XAdES` and XML signature format |
| `rustcrypto` | yes | the built-in cryptographic provider |
| `eu-trusted-lists` | no | the `eu` and `trusted_list` modules: authenticated EU trusted lists |
| `jws` | no | `JwsProvider`, which checks JWS signatures with a provider of CMS signatures |
| `experimental-pq` | no | ML-DSA and SLH-DSA signatures in that provider, where the policy lists their parameter set |
| `xslt` | no | XSLT transforms of signed objects, where the policy admits them |

## License

Apache-2.0
