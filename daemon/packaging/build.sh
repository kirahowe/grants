#!/usr/bin/env bash
# Builds the grants binary with its Secure Enclave library.
#
#   packaging/build.sh                 build ./grants
#   packaging/build.sh check-enclave   also run the test that makes real
#                                      enclave keys. Run this one yourself,
#                                      at the keyboard, not from an agent.
#
# A bare `go build` can't do this. Go refuses a Swift static library named
# on a #cgo LDFLAGS line, so the library's path goes in through CGO_LDFLAGS.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
daemon="$(dirname "$here")"
out="${GRANTS_OUT:-$daemon/build}"
identifier="com.kirahowe.grants"

mkdir -p "$out"
swiftc -O -parse-as-library -emit-library -static -module-name GrantsNative \
  "$daemon/native/enclave.swift" -o "$out/libgrantsnative.a"

cd "$daemon"
export CGO_ENABLED=1
export CGO_LDFLAGS="$out/libgrantsnative.a"

if [ "${1:-}" = "check-enclave" ]; then
  GRANTS_ENCLAVE_TEST=1 go test -tags enclave -count=1 -run TestEnclaveKey -v ./internal/darwin/
fi

go build -tags enclave -trimpath -o "$out/grants" ./cmd/grants

# Go's linker signs its output with the identifier a.out. Sign again with a
# real identifier and the hardened runtime, which an ad-hoc signature can
# carry. The hardened runtime is what stops another process from injecting
# a library into the daemon.
codesign --force --sign - --options runtime --identifier "$identifier" "$out/grants"
codesign --display --verbose=2 "$out/grants" 2>&1 | grep -E '^(Identifier|CodeDirectory|Signature)' || true
echo "built $out/grants"
