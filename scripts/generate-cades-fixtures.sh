#!/usr/bin/env bash
# Regenerate the CAdES fixtures in sdk/tests/fixtures/cades.
#
# OpenSSL is the other party everywhere: the certification authority, the
# signer of the imported signatures, the holder of the key that answers our
# signing requests, and the RFC 3161 time-stamping authority. Nothing here
# keeps a private key; each run makes new ones.
#
# `imported/` holds signatures of `openssl cms -cades`: `attached` with one
# signer, `detached` with two. The external application of `xml-sec-tools
# sdk-consumer` extends them level by level and signs `payload.txt` itself. It
# calls this script for every signature and timestamp, and stores the results.
# A later run of the application has to reproduce those results from the stored
# answers. At the end OpenSSL verifies every stored signature.
#
# Usage: scripts/generate-cades-fixtures.sh
# Requires OpenSSL 3.4 or later for fixed certificate validity dates.
set -euo pipefail

# answer <signature|timestamp> <request file> <answer file>, for the application
if [[ "${1:-}" == answer ]]; then
  cd "$CADES_AUTHORITY"
  case "$2" in
    signature) exec openssl dgst -sha256 -sign signer.key -out "$4" "$3" ;;
    timestamp) exec openssl ts -reply -config ts.cnf -queryfile "$3" -out "$4" ;;
    *) echo "unknown request: $2" >&2; exit 2 ;;
  esac
fi

script="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
repository="$(dirname "$(dirname "$script")")"
output="$repository/sdk/tests/fixtures/cades"
CADES_AUTHORITY="$(mktemp -d)"
export CADES_AUTHORITY
trap 'rm -rf "$CADES_AUTHORITY"' EXIT
mkdir -p "$output/imported" "$output/produced"
cd "$CADES_AUTHORITY"

valid=(-not_before 20260101000000Z -not_after 20450101000000Z)
p256=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256)

openssl genpkey "${p256[@]}" -out root.key
openssl req -x509 -new -key root.key -out root.pem "${valid[@]}" \
  -subj "/CN=xml-sec CAdES Root" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# certificate <name> <extended key usage line> <openssl genpkey arguments...>
certificate() {
  local name="$1" purpose="$2"
  shift 2
  openssl genpkey "$@" -out "$name.key" 2>/dev/null
  cat >"$name.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
authorityKeyIdentifier=keyid
$purpose
EOF
  openssl req -new -key "$name.key" -subj "/CN=xml-sec CAdES $name" |
    openssl x509 -req -CA root.pem -CAkey root.key "${valid[@]}" \
      -extfile "$name.ext" -out "$name.pem"
  openssl x509 -in "$name.pem" -outform DER -out "$output/$name.der"
}

openssl x509 -in root.pem -outform DER -out "$output/root.der"
certificate signer "" "${p256[@]}"
certificate cosigner "" -algorithm RSA -pkeyopt rsa_keygen_bits:2048
# RFC 3161 §2.3: a critical extended key usage of id-kp-timeStamping alone.
certificate tsa "extendedKeyUsage=critical,timeStamping" "${p256[@]}"

cat >ca.cnf <<'EOF'
[ca]
default_ca = authority

[authority]
database = ./index.txt
default_md = sha256
EOF
: >index.txt
openssl ca -config ca.cnf -gencrl -keyfile root.key -cert root.pem \
  -crl_lastupdate 20270101000000Z -crl_nextupdate 20450101000000Z -out root.crl
openssl crl -in root.crl -outform DER -out "$output/root.crl"

echo 01 >serial
cat >ts.cnf <<'EOF'
[tsa]
default_tsa = authority

[authority]
serial = ./serial
crypto_device = builtin
signer_cert = ./tsa.pem
signer_key = ./tsa.key
signer_digest = sha256
default_policy = 1.3.6.1.4.1.55555.1
digests = sha256, sha512
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
EOF

printf 'The content every one of these signatures covers\n' >"$output/payload.txt"
sign=(openssl cms -sign -cades -binary -nosmimecap -md sha256 -outform DER
  -in "$output/payload.txt" -signer signer.pem -inkey signer.key)
"${sign[@]}" -nodetach -out "$output/imported/attached.b-b.der"
"${sign[@]}" -signer cosigner.pem -inkey cosigner.key -out "$output/imported/detached.b-b.der"

cd "$repository"
cargo run --quiet -p xml-sec-tools -- sdk-consumer "$CADES_AUTHORITY/applications" cades "$script"

cd "$CADES_AUTHORITY"
for signature in "$output"/{imported,produced}/*.der; do
  content=()
  case "$signature" in */detached.*) content=(-content "$output/payload.txt") ;; esac
  openssl cms -verify -cades -binary -purpose any -CAfile root.pem -inform DER \
    -in "$signature" ${content[@]+"${content[@]}"} -out verified.txt
  cmp verified.txt "$output/payload.txt"
done
