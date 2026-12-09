#!/bin/sh
# Applies the DAAISA changes to a CometBFT v0.38.12 checkout (ADR 0015, 0016, 0019).
# Each patch script refuses to apply if the upstream code differs.
#   sh coordination/cometbft_daaisa/apply.sh /path/to/cometbft
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; SRC="$1"
python3 "$HERE/patch_kvstore.py" "$SRC/abci/example/kvstore/kvstore.go"
python3 "$HERE/patch_proxy.py" "$SRC/proxy/client.go"
cp "$HERE/kvstore_daaisa_test.go" "$HERE/daaisa_app.go" "$HERE/daaisa_app_test.go" \
   "$HERE/daaisa_decide.go" "$HERE/daaisa_decide_test.go" "$SRC/abci/example/kvstore/"
mkdir -p "$SRC/abci/example/kvstore/testdata"
cp "$HERE/testdata/reqai_vectors.json" "$SRC/abci/example/kvstore/testdata/"
# ADR 0019: the OPA Go library evaluates the policy inside the app (pinned
# version; go.sum is checked against the Go checksum database)
(cd "$SRC" && go get github.com/open-policy-agent/opa@v0.70.0 && go mod tidy)
# the verdict fault modes compile only with -tags daaisa_faults (E16 test build)
if [ -d "$HERE/../cometbft_byzantine" ]; then
  cp "$HERE/../cometbft_byzantine/daaisa_decide_faults.go" "$HERE/../cometbft_byzantine/daaisa_decide_faults_test.go" \
     "$SRC/abci/example/kvstore/"
fi
