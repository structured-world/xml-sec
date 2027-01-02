# xml-sec-xades

Validate XAdES baseline signatures from B-B through B-LTA over an
[xml-sec](https://crates.io/crates/xml-sec) verified XMLDSig session.
The adapter uses the authenticated references and signer evidence from
that session rather than parsing the document a second time.

```sh
cargo add xml-sec-xades
```

For verification with `no_std` and `alloc`, disable default features, select
`xml-backend-xmloxide` or `xml-backend-roxmltree`, and supply a crypto provider
or enable `rustcrypto`. The `produce` feature requires `std` and adds creation,
countersigning, timestamp and validation data augmentation, and archive renewal.
`experimental-pq` adds ML-DSA and SLH-DSA to the built-in provider; a signature
by one of them validates only under a policy that lists its parameter set.

The same `Document` view answers the ETSI TS 119 612 trusted-list signature
profile that `structured_xades::trusted_list::profile::check` reads: the
list's document root, the enveloped coverage of its reference and each
`KeyInfo` value against the checked operator certificate. After
`Document::with_list_signature` names that signature,
`structured_xades::trusted_list::read` reads the list it covers. Coverage says
who wrote the list; whether that signer may speak for its scheme is for the
application to decide. The `eu-trusted-lists` feature of
[structured-signature](https://crates.io/crates/structured-signature) does so
for the lists of the European Union.

## Files of an ASiC container

An ASiC container (ETSI EN 319 162-1) keeps its XAdES signatures in
`META-INF/signatures*.xml`, and each signature names the container's files by
URI. The application reads the ZIP; this crate and `xml-sec` open no file and
know no member name. To verify:

1. Permit local external References and nothing remote:
   `policy.uris.references = UriTypeSet::SAME_DOCUMENT.with_external_locations(true, false)`.
2. List the keys with `VerifyContext::reference_resource_keys`: each distinct
   URI once, resolved against XML Base, its percent escapes as written.
3. Answer them through a `LazyExternalResources`, which asks only after the
   `SignatureValue` verified. A key without an answer leaves its Reference
   `ReferenceUnavailable`; other bytes make it a `ReferenceDigestMismatch`.

To sign, pass `DataObject::Detached` for each file and the bytes, keyed by the
same URIs, in `Request::resources`. Percent-encode a file name when writing
its URI: `test file.txt` is `test%20file.txt`, and a file whose name contains
the characters `%20` is written with `%2520`.

The [`structured-asic`](https://crates.io/crates/structured-asic) crate
resolves a key to a member and checks the member's bytes:

```rust
use structured_asic::uri::{Part, Target, resolve};
use structured_asic::zip::Archive;
use structured_asn1::memory::Memory;
use structured_asn1::range::RangeSource;

/// The octets of the container file `key` names, at most `most` of them; the
/// error is the number of octets read or refused, 0 where no file answers.
async fn file<S: RangeSource>(
    archive: &Archive<'_, S>,
    key: &str,
    most: usize,
    work: &Memory,
) -> Result<Vec<u8>, usize> {
    // URIs in META-INF resolve against the container root (Annex A.6).
    let target = resolve(b"META-INF/signatures.xml", key, work).map_err(|_| 0_usize)?;
    // Not a file: a URI outside the container, a query or a fragment.
    let Target::Member { name, part: Part::Whole } = target else {
        return Err(0);
    };
    // Two files of one name are ambiguous: neither is chosen.
    let names = archive.find(name.as_ref(), work).map_err(|_| 0_usize)?;
    if names.len() != 1 {
        return Err(0);
    }
    let member = names.member(0, work).map_err(|_| 0_usize)?.ok_or(0_usize)?;
    let length = usize::try_from(member.decoded_length()).unwrap_or(usize::MAX);
    if length > most {
        return Err(length);
    }
    // Fails unless the CRC matches the bytes.
    let bytes = member.read_bytes(work).await.map_err(|_| length)?;
    Ok(bytes.to_vec())
}
```

A valid signature covers only the files it references. Whether every file of
the container is signed, and whether the container has the ASiC-S or ASiC-E
form, are checks of the container that the application makes.

## What the caller decides

The caller supplies trust anchors, verification time and external data, and
performs timestamp authority exchanges. A structural level alone does not
establish trust. Inspect the validation results for the selected signature
and its evidence. See the [API documentation](https://docs.rs/xml-sec-xades)
for the validation and signing entry points.
