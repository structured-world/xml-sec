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

The same `Document` view answers the ETSI TS 119 612 trusted-list signature
profile that `structured_xades::trusted_list::profile::check` reads: the
list's document root, the enveloped coverage of its reference and each
`KeyInfo` value against the checked operator certificate.

The caller supplies trust anchors, verification time and external data, and
performs timestamp authority exchanges. A structural level alone does not
establish trust. Inspect the validation results for the selected signature
and its evidence. See the [API documentation](https://docs.rs/xml-sec-xades)
for the validation and signing entry points.
