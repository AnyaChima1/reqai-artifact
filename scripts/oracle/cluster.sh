#!/bin/bash
# Launch N Oracle Ampere A1 instances on the daaisa-req09-mesh NSG (TCP 26656
# and 7000 open between members), run one command against them, then
# terminate every instance and VERIFY TERMINATED (rule R8), whatever happens.
#   scripts/oracle/cluster.sh <N> <outdir> <command> [args...]
# The command gets CLUSTER_INSTANCES (lines "idx ocid public_ip private_ip"),
# CLUSTER_KEY and CLUSTER_OUT in its environment. Node 0 has 2 OCPU / 12 GB
# (it runs the harness), the others 1 OCPU / 6 GB. Run from the repo root.
set -euo pipefail
N="$1"; OUTDIR="$2"; shift 2
T=<OCID_REDACTED>
SUBNET=<OCID_REDACTED>
NSG=<OCID_REDACTED>
IMAGE=<OCID_REDACTED>
KEY=oracle_keys/ssh-key-2026-07-15.key
mkdir -p "$OUTDIR"
# provenance gate before any instance is launched (the command copies this
# tree and writes COMMIT from HEAD, so HEAD must be a clean SUT tree)
. scripts/oracle/sut_guard.sh
sut_guard "$OUTDIR" || exit 1
export CLUSTER_COMMIT="$(cat "$OUTDIR/COMMIT")"
[ -f "$OUTDIR/DIRTY" ] && export CLUSTER_DIRTY="$OUTDIR/DIRTY"
INST="$OUTDIR/instances.txt"; : > "$INST"
IIDS=()
cleanup() {
  for iid in "${IIDS[@]}"; do oci compute instance terminate --instance-id "$iid" --force >/dev/null 2>&1 || true; done
  for iid in "${IIDS[@]}"; do
    state=unknown
    for i in $(seq 1 80); do
      state=$(oci compute instance get --instance-id "$iid" --query 'data."lifecycle-state"' --raw-output 2>/dev/null || echo unknown)
      [ "$state" = TERMINATED ] && break
      sleep 15
    done
    echo "instance $iid state: $state" | tee -a "$OUTDIR/teardown.txt"
  done
}
trap cleanup EXIT

printf '{"ssh_authorized_keys": "%s"}' "$(cat $KEY.pub)" > "$OUTDIR/.meta.json"
for n in $(seq 0 $((N - 1))); do
  if [ "$n" -eq 0 ]; then SHAPE='{"ocpus": 2, "memoryInGBs": 12}'; else SHAPE='{"ocpus": 1, "memoryInGBs": 6}'; fi
  iid=""
  for AD in <AD_REDACTED> <AD_REDACTED> <AD_REDACTED>; do
    iid=$(oci compute instance launch -c "$T" --availability-domain "$AD" --shape VM.Standard.A1.Flex \
          --shape-config "$SHAPE" --image-id "$IMAGE" --subnet-id "$SUBNET" --nsg-ids "[\"$NSG\"]" \
          --assign-public-ip true --display-name "daaisa-cluster-$n" --metadata "file://$OUTDIR/.meta.json" \
          --query 'data.id' --raw-output 2>/dev/null) && break || iid=""
  done
  [ -n "$iid" ] || { echo "launch of node $n failed in all ADs (capacity?)"; exit 1; }
  IIDS+=("$iid")
done
for n in $(seq 0 $((N - 1))); do
  # poll: the VNIC (and its addresses) appears only some time after RUNNING
  pub=""; priv=""
  for i in $(seq 1 90); do
    pub=$(oci compute instance list-vnics --instance-id "${IIDS[$n]}" --query 'data[0]."public-ip"' --raw-output 2>/dev/null || true)
    priv=$(oci compute instance list-vnics --instance-id "${IIDS[$n]}" --query 'data[0]."private-ip"' --raw-output 2>/dev/null || true)
    [ -n "$pub" ] && [ -n "$priv" ] && break
    sleep 10
  done
  [ -n "$pub" ] && [ -n "$priv" ] || { echo "node $n has no address"; exit 1; }
  echo "$n ${IIDS[$n]} $pub $priv" | tee -a "$INST"
done
sut_recheck "$OUTDIR" || exit 1
CLUSTER_INSTANCES="$INST" CLUSTER_KEY="$KEY" CLUSTER_OUT="$OUTDIR" "$@"
