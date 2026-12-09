#!/bin/sh
# Build CometBFT v0.38.12 with the DAAISA ledger app (ADR 0016,
# --proxy_app=daaisa) and the kvstore evidence fixes (ADR 0015).
#   patch_kvstore.py   kvstore: one punishment per validator per block, no
#                      panic on evidence for a removed validator (ADR 0015)
#   patch_proxy.py     registers --proxy_app=daaisa (persistent) and
#                      daaisa_memory in the proxy client creator
#   daaisa_app.go      the ledger app: no validator txs, signed canonical
#                      writes from allowlisted writers inside their
#                      identity-bound scopes, write-once keys
#   daaisa_decide.go   ledger-path decisions (ADR 0019): the app evaluates the
#                      site policy with the OPA Go library (v0.70.0, added to
#                      go.mod by apply.sh) and commits the verdict
# Runs the DAAISA app tests, the ADR 0015 regression tests and the upstream
# kvstore and proxy tests before building.
#
# Pinned inputs: the source is fetched by the commit the v0.38.12 tag points
# to (a moved tag cannot change the build), and the Go toolchain image by
# its index digest. The same pins are in deploy/scale/Dockerfile.cometbft.
#   sh coordination/cometbft_daaisa/build.sh [arm64|amd64] [linux|darwin]   -> build/cometbft-0.38.12-daaisa-<os>-<arch>
# (linux is what every reported run uses; darwin is for the dev loop on a Mac,
# cross-compiled in the same pinned toolchain after the same tests)
#
# Also builds the E16 test binary build/cometbft-0.38.12-daaisa-faults-<os>-<arch>
# from the same tree with -tags daaisa_faults: the ledger app plus the
# verdict fault modes of coordination/cometbft_byzantine/daaisa_decide_faults.go,
# selected at run time by DAAISA_VERDICT_FAULT. The ledger binary holds no
# fault code. An earlier ledger binary in build/ is kept as
# <name>.before-adr0019 (the DSN runs used the build of their own tag).
set -eu
ARCH="${1:-arm64}"
OS="${2:-linux}"
COMETBFT_COMMIT=9722b6dfa1d0da3c3d4f73c1c779479971959d94   # v0.38.12
GO_IMAGE=golang:1.22.6-bookworm@sha256:d31e093e3aeaee68ccee6c4c96e554ef0f192ea37ae684d91b206bec17377f19
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
mkdir -p "$ROOT/build"
OUT="$ROOT/build/cometbft-0.38.12-daaisa-$OS-$ARCH"
if [ "$OS" = linux ] && [ -f "$OUT" ] && [ ! -f "$OUT.before-adr0019" ]; then cp -p "$OUT" "$OUT.before-adr0019"; fi
docker run --rm -v "$HERE:/patch/cometbft_daaisa:ro" -v "$HERE/../cometbft_byzantine:/patch/cometbft_byzantine:ro" -v "$ROOT/build:/out" -e GOFLAGS=-buildvcs=false "$GO_IMAGE" sh -ec "
  git init -q /src && cd /src
  git fetch -q --depth 1 https://github.com/cometbft/cometbft.git $COMETBFT_COMMIT
  git checkout -q FETCH_HEAD
  test \"\$(git rev-parse HEAD)\" = $COMETBFT_COMMIT
  sh /patch/cometbft_daaisa/apply.sh /src
  # a failing test stops the build (a pipe into grep would hide the exit code)
  go test -count=1 -v ./abci/example/kvstore/ >/tmp/kv.log 2>&1 || { cat /tmp/kv.log; exit 1; }
  grep -E '^(--- |ok|FAIL)' /tmp/kv.log
  go test -count=1 ./proxy/ >/tmp/proxy.log 2>&1 || { cat /tmp/proxy.log; exit 1; }
  go test -count=1 -tags daaisa_faults ./abci/example/kvstore/ >/tmp/faults.log 2>&1 || { cat /tmp/faults.log; exit 1; }
  CGO_ENABLED=0 GOOS=$OS GOARCH=$ARCH go build -trimpath -o /out/cometbft-0.38.12-daaisa-$OS-$ARCH ./cmd/cometbft
  CGO_ENABLED=0 GOOS=$OS GOARCH=$ARCH go build -trimpath -tags daaisa_faults -o /out/cometbft-0.38.12-daaisa-faults-$OS-$ARCH ./cmd/cometbft
  sha256sum /out/cometbft-0.38.12-daaisa-$OS-$ARCH /out/cometbft-0.38.12-daaisa-faults-$OS-$ARCH"
