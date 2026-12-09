#!/bin/sh
# Privilege-separation check (PLAN.md WS2): signer, dispatch and agent run as
# three different Linux users in a throwaway container. Run from the repo root:
#   sh agents/core/privsep/run_privsep_check.sh
# Needs Docker, the local OPA sidecar with its tokens and the local ledger
# with a policy writer key (docker compose up opa cometbft; ADR 0016, 0017).
# The reader token and the policy writer key are mounted read-only; inside
# the container root copies each to the one service user that needs it.
# daaisa-operator holds the declared operator role; daaisa-intruder is in the
# services' group (the socket files admit it) but in no declared role, so its
# refusal at the signer and dispatch sockets comes from the peer uid check.
set -e
OPA_DIR="${DAAISA_OPA_TOKEN_DIR:-$HOME/.daaisa/opa}"
LEDGER_KEYS="${DAAISA_LEDGER_KEY_DIR:-$HOME/.daaisa/run/ledger}"
docker run --rm --add-host=host.docker.internal:host-gateway \
  -v "$(pwd)":/repo:ro -v "$OPA_DIR":/opa:ro -v "$LEDGER_KEYS":/ledger-keys:ro \
  -e DAAISA_OPA_ENDPOINTS=http://host.docker.internal:8181 \
  -e DAAISA_POLICY_LEDGER_RPC=http://host.docker.internal:26657 \
  python:3.11-slim sh -c '
    pip install -q cryptography==49.0.0 requests==2.34.2 >/dev/null 2>&1 &&
    useradd -r daaisa-signer && useradd -r daaisa-dispatch && useradd -r -m daaisa-agent &&
    useradd -r daaisa-operator && useradd -r daaisa-intruder &&
    groupadd daaisa-auth && usermod -aG daaisa-auth daaisa-agent &&
    usermod -aG daaisa-auth daaisa-signer && usermod -aG daaisa-auth daaisa-dispatch &&
    usermod -aG daaisa-auth daaisa-operator && usermod -aG daaisa-auth daaisa-intruder &&
    python3 /repo/agents/core/privsep/privsep_check.py'
