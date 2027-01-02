#!/usr/bin/env bash
# Sign the JWS and CMS fixtures of sdk/tests/jws.rs again.
#
# OpenSSL is the independent signer. Every `<alg>.input` is a JWS signing input
# (RFC 7515 §5.1: encoded header, dot, encoded payload) whose header carries
# the certificate of its key and its SHA-256 digest; `<alg>.sig` is the
# signature as OpenSSL writes it, so an ECDSA one is DER. The inputs and the
# keys stay as they are: two keys of this directory, the others shared with the
# XML signature fixtures.
#
# `p256-cms.der` is a CMS SignedData of the key that signs ES256.input and
# enveloped-sha256-ecdsa-sha256.xml. `PS256-restricted.sig` is made with an
# id-RSASSA-PSS key that admits SHA-256 alone.
#
# Usage: scripts/generate-jws-fixtures.sh
set -euo pipefail

repository="$(cd "$(dirname "$0")/.." && pwd)"
keys="$repository/tests/fixtures/keys"
ed25519="$repository/tests/fixtures/xmldsig/keys/eddsa/eddsa-ed25519-key.pem"
cd "$repository/sdk/tests/fixtures/jws"

# sign <input> <signature> <key> <openssl dgst arguments...>
sign() {
  local input="$1" signature="$2" key="$3"
  shift 3
  openssl dgst "$@" -sign "$key" -out "$signature" "$input"
}

for bits in 256 384 512; do
  sign "RS$bits.input" "RS$bits.sig" "$keys/rsa/rsa-2048-key.pem" "-sha$bits"
  # RFC 7518 §3.5: a salt as long as the digest.
  sign "PS$bits.input" "PS$bits.sig" "$keys/rsa/rsa-2048-key.pem" "-sha$bits" \
    -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest
done
sign PS256.input PS256-restricted.sig pss-key.pem -sha256 \
  -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest
sign ES256.input ES256.sig "$keys/ec/ec-prime256v1-key.pem" -sha256
sign ES384.input ES384.sig "$keys/ec/ec-prime384v1-key.pem" -sha384
sign ES512.input ES512.sig p521-key.pem -sha512
for name in Ed25519 EdDSA; do
  openssl pkeyutl -sign -rawin -inkey "$ed25519" -in "$name.input" -out "$name.sig"
done

openssl cms -sign -binary -nodetach -md sha256 -in ES256.input -outform DER \
  -signer "$keys/ec/ec-prime256v1-cert.pem" -inkey "$keys/ec/ec-prime256v1-key.pem" \
  -out p256-cms.der
