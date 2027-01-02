//! An application that signs and extends CMS signatures with the CAdES
//! packages of the registry and AWS-LC. It has no XML package, no PDF package
//! and no package of the SDK's repository.
//!
//! The signer and the time-stamping authority are other parties: OpenSSL
//! answered every request, and what this program makes of the answers is the
//! signature that OpenSSL verified.

mod aws_lc;
mod extension;
mod fixtures;
mod production;

fn main() {
    let fixtures = fixtures::Fixtures::from_arguments();
    production::released_signatures_are_checked(&fixtures);
    production::refusals_keep_their_cause(&fixtures);
    extension::every_level_is_reached(&fixtures);
    extension::what_is_missing_is_named(&fixtures);
    println!("CAdES signatures are made and extended by the application");
}
