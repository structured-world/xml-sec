# signature-sdk-contracts

The contract between [`signature-sdk`](https://docs.rs/signature-sdk) and its
signature formats. Applications use that crate; this one is for a crate that
adds a format.

A format implements two traits:

- `Format` recognizes a document and reads it. It answers that the document is
  not of this format, that it is, or that it looks like it and does not read.
- `Document` validates what was read, so nothing is parsed twice.

Both receive an `Operation`: the caller's memory and work account, and its
cancellation, which the format asks between the steps of its work.

Without features the crate depends on no signature format and on no validation.
The `ades` feature adds what every AdES format shares, in the terms of ETSI
EN 319 102-1: the trust snapshot, the constraints and the report. A format
that produces that report composes with the others in one validator.

## License

Apache-2.0
