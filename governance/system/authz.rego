package system.authz

# OPA API authorization for the governance sidecar (ADR 0017). OPA runs with
# --authentication=token --authorization=basic.
#
#   anyone        GET /health (liveness probes)
#   reader token  POST /v1/data/grid/governance (decisions)
#                 GET  /v1/policies              (the live module set, from
#                                                 which signer and dispatch
#                                                 recompute the version)
#   writer token  everything (the policy installer: the policy hub sidecar),
#                 on the REST path only
#
# Two ways to load it:
# - REST path (governance.policy_source = "opa_api"): this module and the
#   token hashes under data.daaisa_opa_tokens, a JSON file outside the
#   repository created by `python -m agents.core.governance opa-tokens`;
# - signed bundle (governance.policy_source = "signed_bundle", round-3
#   finding 5): this module inside the signed policy bundle, the hashes from
#   the environment (DAAISA_OPA_READER_SHA256, from authz-data/authz.env),
#   and DAAISA_OPA_POLICY_SOURCE=signed_bundle. In that mode no token may
#   write anything: the writer token has the reader's rights only. OPA
#   also refuses writes under the bundle's roots on its own.
#
# Tokens are compared by sha256, so the hash file reveals no token. A reader
# cannot read data.daaisa_opa_tokens, query other packages, or change policy.

default allow := false

runtime_env := object.get(opa.runtime(), "env", {})

signed_bundle if runtime_env.DAAISA_OPA_POLICY_SOURCE == "signed_bundle"

reader_hash := data.daaisa_opa_tokens.reader if not signed_bundle

reader_hash := runtime_env.DAAISA_OPA_READER_SHA256 if signed_bundle

writer_hash := data.daaisa_opa_tokens.writer if not signed_bundle

writer_hash := runtime_env.DAAISA_OPA_WRITER_SHA256 if signed_bundle

allow if input.path == ["health"]

is_writer if {
	is_string(writer_hash)
	writer_hash != ""
	crypto.sha256(input.identity) == writer_hash
}

is_reader if {
	is_string(reader_hash)
	reader_hash != ""
	crypto.sha256(input.identity) == reader_hash
}

# signed-bundle mode: the writer may read, never write
is_reader if {
	signed_bundle
	is_writer
}

allow if {
	is_writer
	not signed_bundle
}

allow if {
	is_reader
	input.method == "POST"
	input.path == ["v1", "data", "grid", "governance"]
}

allow if {
	is_reader
	input.method == "GET"
	input.path == ["v1", "policies"]
}
