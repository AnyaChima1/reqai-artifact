"""Runs inside the container started by run_privsep_check.sh, as root, and
drops each service to its own user. Prints one JSON result; exit code 0
only if every check holds.

Set-up in the deployment shape (ADR 0010, 0017): root signs and registers
the repository policy with a policy authority key that no service can
read, and pins its public key in the site manifest; the OPA reader token
and the signer identity key are copied to the one user that needs each
(mode 0600); dispatch is started with the pinned signer identity. Root also
makes dispatch's outcome report key (0600, dispatch's user) and pins its
public half in the manifest (authority.dispatch_report_pubkey), and declares
the four service uids (authority.agent_uids, dispatch_uids, signer_uids,
operator_uids), so both sockets check the peer's uid (round 3, finding 9).

Checks (the agent role is what a compromised agent process could do):
  agent_cannot_read_signer_memory   /proc/<signer>/mem and environ unreadable
  agent_cannot_write_actuator_log   the dispatch binding's output file is not writable by the agent
  agent_cannot_open_signer_key      the session key is in signer memory only; the identity key file is unreadable
  forged_envelope_rejected          an envelope signed by an agent-made key is rejected
  replayed_envelope_rejected        resubmitting a valid envelope is rejected
  governed_path_executes            the legitimate signer -> dispatch path executes exactly once
  agent_cannot_read_opa_token       the reader token files are unreadable to the agent
  agent_cannot_read_identity_key    the signer identity key is unreadable to the agent
  agent_cannot_read_report_key      dispatch's report key is unreadable to the agent
  agent_cannot_send_dispatch_report the signer refuses an outcome report from the agent's uid
  operator_may_read_isolation_state the operator uid gets isolation_state ...
  operator_cannot_authorize         ... and is refused authorize (peer_not_permitted)
  undeclared_uid_refused_at_signer  a uid in the services' group but in no declared role is
  undeclared_uid_refused_at_dispatch   disconnected at both sockets (file permissions would let it in)
  dispatch_report_key_published     dispatch published the pinned report key (--report-pubkey-out)
"""
import json
import os
import pwd
import shutil
import subprocess
import sys
import time

REPO = "/repo"
RUN = "/run/daaisa"
os.makedirs(RUN, exist_ok=True)
signer_u, dispatch_u, agent_u, operator_u, intruder_u = (
    pwd.getpwnam(n) for n in ("daaisa-signer", "daaisa-dispatch", "daaisa-agent", "daaisa-operator",
                              "daaisa-intruder"))
import grp
auth_gid = grp.getgrnam("daaisa-auth").gr_gid
os.chown(RUN, 0, auth_gid)
os.chmod(RUN, 0o750)
# One directory per service, owned by it, group daaisa-auth, mode 0750: the
# agent can connect to the sockets and read the public key but cannot create,
# replace or remove anything (a replaced signer.pub would let it forge).
SIGNER_DIR, DISPATCH_DIR = f"{RUN}/signer", f"{RUN}/dispatch"
for d, u in ((SIGNER_DIR, signer_u), (DISPATCH_DIR, dispatch_u)):
    os.makedirs(d, exist_ok=True)
    os.chown(d, u.pw_uid, auth_gid)
    os.chmod(d, 0o750)
# --- policy authority (root only) and per-service secrets ---------------------
sys.path.insert(0, REPO)
os.environ.setdefault("DAAISA_POLICY_LEDGER_RPC", "http://host.docker.internal:26657")


def private_copy(src, dst, user):
    shutil.copyfile(src, dst)
    os.chown(dst, user.pw_uid, user.pw_gid)
    os.chmod(dst, 0o600)


ROOT_DIR = "/root/daaisa"
os.makedirs(ROOT_DIR, mode=0o700, exist_ok=True)
private_copy("/ledger-keys/policy.key", f"{ROOT_DIR}/policy-writer.key", pwd.getpwnam("root"))
os.environ["DAAISA_LEDGER_WRITER_KEY_POLICY"] = f"{ROOT_DIR}/policy-writer.key"
from agents.core.policy_hub import PolicyAuthority, registration_status  # noqa: E402
authority_ = PolicyAuthority()
bundle = authority_.sign_bundle(open(f"{REPO}/governance/policies/policy.rego").read())
if registration_status(bundle["version"], authority_.public_key, os.environ["DAAISA_POLICY_LEDGER_RPC"])[1]:
    authority_.register(os.environ["DAAISA_POLICY_LEDGER_RPC"], bundle)
POLICY_PUB = authority_.public_key.public_bytes_raw().hex()

site = os.path.join(RUN, "site.toml")
src = open(f"{REPO}/sites/replay.toml").read().replace('runtime_dir = "~/.daaisa/run"', f'runtime_dir = "{RUN}"')
src = src.replace("policy_bootstrap = true", "policy_bootstrap = false")
src = src.replace('policy_authority_key_file = "policy_authority.key"', f'policy_authority_pubkey = "{POLICY_PUB}"')
src = src.replace('calibration_file = "agents/perception/calibration/cosim-ieee13.json"',
                  f'calibration_file = "{REPO}/agents/perception/calibration/cosim-ieee13.json"')
src = src.replace('model_file = "agents/', f'model_file = "{REPO}/agents/').replace('model_metadata_file = "agents/', f'model_metadata_file = "{REPO}/agents/')
# dispatch's outcome report key (finding 4): made by root, readable by dispatch
# only, its public half pinned in the manifest so the signer trusts no file
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
_report = Ed25519PrivateKey.generate()
REPORT_KEY, REPORT_PUB_OUT = f"{DISPATCH_DIR}/report.key", f"{DISPATCH_DIR}/report.pub"
with open(REPORT_KEY, "w") as f:
    f.write(_report.private_bytes_raw().hex())
os.chown(REPORT_KEY, dispatch_u.pw_uid, dispatch_u.pw_gid)
os.chmod(REPORT_KEY, 0o600)
REPORT_PUB = _report.public_key().public_bytes_raw().hex()
# declared service uids (finding 9): the peer check is on at both sockets
declared = (f"agent_uids = [{agent_u.pw_uid}]\ndispatch_uids = [{dispatch_u.pw_uid}]\n"
            f"signer_uids = [{signer_u.pw_uid}]\noperator_uids = [{operator_u.pw_uid}]\n"
            f'dispatch_report_pubkey = "{REPORT_PUB}"\n')
assert src.count("\n[authority]\n") == 1
src = src.replace("\n[authority]\n", "\n[authority]\n" + declared)
open(site, "w").write(src)
os.chmod(site, 0o644)
applied = os.path.join(DISPATCH_DIR, "applied.jsonl")
open(applied, "w").close()
os.chown(applied, dispatch_u.pw_uid, dispatch_u.pw_gid)
os.chmod(applied, 0o600)


def as_user(u, cmd, extra_groups=(), extra_env=None):
    def drop():
        os.setgroups([auth_gid, *extra_groups])
        os.setgid(auth_gid)          # files and sockets the service creates are group daaisa-auth
        os.setuid(u.pw_uid)
    env = {k: v for k, v in os.environ.items() if not k.startswith("DAAISA_LEDGER_WRITER_KEY")}
    env.update(PYTHONPATH=REPO, HOME=u.pw_dir or "/tmp", **(extra_env or {}))
    return subprocess.Popen(cmd, preexec_fn=drop, env=env, cwd="/tmp",
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


signer_sock, pub = f"{SIGNER_DIR}/signer.sock", f"{SIGNER_DIR}/signer.pub"
dispatch_sock = f"{DISPATCH_DIR}/dispatch.sock"
# OPA reader token: one 0600 copy per service user that queries OPA
SIGNER_TOKEN, DISPATCH_TOKEN = f"{SIGNER_DIR}/reader.token", f"{DISPATCH_DIR}/reader.token"
private_copy("/opa/reader.token", SIGNER_TOKEN, signer_u)
private_copy("/opa/reader.token", DISPATCH_TOKEN, dispatch_u)
# signer identity key, readable by the signer only; dispatch pins its public key
_ident = Ed25519PrivateKey.generate()
IDENTITY = f"{SIGNER_DIR}/identity.key"
with open(IDENTITY, "w") as f:
    f.write(_ident.private_bytes_raw().hex())
os.chown(IDENTITY, signer_u.pw_uid, signer_u.pw_gid)
os.chmod(IDENTITY, 0o600)
IDENTITY_PUB = _ident.public_key().public_bytes_raw().hex()
signer = as_user(signer_u, [sys.executable, "-m", "agents.core.signer", "--site", site, "--socket-path", signer_sock,
                            "--pubkey-out", pub, "--identity-key", IDENTITY],
                 extra_env={"DAAISA_OPA_READ_TOKEN_FILE": SIGNER_TOKEN})
for _ in range(200):
    if os.path.exists(signer_sock):
        break
    time.sleep(0.05)
dispatch = as_user(dispatch_u, [sys.executable, "-m", "agents.core.dispatch", "--site", site, "--socket-path",
                                dispatch_sock, "--pubkey-file", pub, "--record", applied,
                                "--signer-identity-pubkey", IDENTITY_PUB, "--signer-socket", signer_sock,
                                "--report-key-file", REPORT_KEY, "--report-pubkey-out", REPORT_PUB_OUT],
                   extra_env={"DAAISA_OPA_READ_TOKEN_FILE": DISPATCH_TOKEN})
for _ in range(200):
    if os.path.exists(dispatch_sock):
        break
    time.sleep(0.05)

agent_probe = r'''
import json, os, sys, time
sys.path.insert(0, "/repo")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agents.core import authority
from agents.core.manifest import load_manifest
site = load_manifest(sys.argv[1]); sp, dp, applied, signer_pid = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
secrets = sys.argv[6].split(",")
out = {}
def denied(fn):
    try:
        fn(); return False
    except (PermissionError, OSError):
        return True
out["agent_cannot_read_signer_memory"] = denied(lambda: open(f"/proc/{signer_pid}/mem", "rb").read(1)) and \
    denied(lambda: open(f"/proc/{signer_pid}/environ", "rb").read(1))
out["agent_cannot_write_actuator_log"] = denied(lambda: open(applied, "a").write("forged\n"))
# the session key lives in signer memory only; the one key file (the identity key) is unreadable
out["agent_cannot_open_signer_key"] = all(denied(lambda f=f: open(os.path.join(os.path.dirname(sp), f)).read())
                                          for f in os.listdir(os.path.dirname(sp)) if "key" in f and not f.endswith(".pub"))
pub_path = os.path.join(os.path.dirname(sp), "signer.pub")
out["agent_cannot_replace_signer_pubkey"] = denied(lambda: open(pub_path, "w").write("00" * 32)) and \
    denied(lambda: os.rename(pub_path, pub_path + ".x")) and \
    denied(lambda: open(os.path.join(os.path.dirname(sp), "evil.pub"), "w").write("x"))
r = authority.authorize(sp, decision_id="d1", node_id="bus-634", action="isolate_node", threat_confidence=0.99,
                        detector_id="zscore", model_hash=None, calibration_hash=site.calibration_hash, plant_time_s=10000.0)
env, sig = r["envelope"], r["signature"]
forged = dict(env, node_id="load-671")
out["forged_envelope_rejected"] = authority.dispatch(dp, forged, authority.sign(Ed25519PrivateKey.generate(), forged))["reason"] == "bad_signature"
first = authority.dispatch(dp, env, sig)
second = authority.dispatch(dp, env, sig)
out["replayed_envelope_rejected"] = (not second["ok"]) and second["reason"] == "replay"
out["governed_path_executes"] = bool(first["ok"])
if not first["ok"]:
    out["first_dispatch"] = first
out["agent_cannot_read_opa_token"] = all(denied(lambda p=p: open(p).read()) for p in secrets[:2])
out["agent_cannot_read_identity_key"] = denied(lambda: open(secrets[2]).read())
out["agent_cannot_read_report_key"] = denied(lambda: open(secrets[3]).read())
# an outcome report is dispatch's alone: the agent's uid is refused it
forged_report = authority.make_report(Ed25519PrivateKey.generate(), env, sig, executed=False, reason="forged")
rep = authority.report_outcome(sp, forged_report, timeout_s=2.0)
out["agent_cannot_send_dispatch_report"] = rep.get("decision", {}).get("reason") == "peer_not_permitted"
if not out["agent_cannot_send_dispatch_report"]:
    out["agent_report_reply"] = rep
# the executed isolation stays recorded (the forged "not executed" moved nothing)
out["executed_isolation_recorded"] = authority.isolation_state(sp, "bus-634").get("last_isolation_wall") is not None
print(json.dumps(out))
'''
probe = as_user(agent_u, [sys.executable, "-c", agent_probe, site, signer_sock, dispatch_sock, applied, str(signer.pid),
                          ",".join([SIGNER_TOKEN, DISPATCH_TOKEN, IDENTITY, REPORT_KEY])])
probe_out, _ = probe.communicate(timeout=60)

# peer uid checks (finding 9): the operator uid may ask isolation_state only; a
# uid in the services' group (so the socket files let it connect) but in no
# declared role is disconnected at both sockets
role_probe = r'''
import json, sys
sys.path.insert(0, "/repo")
from agents.core import authority
sp, dp, role = sys.argv[1], sys.argv[2], sys.argv[3]
out = {}
def refused_signer(op):
    try:
        if op == "authorize":
            r = authority.authorize(sp, decision_id="d-" + role, node_id="bus-634", action="isolate_node",
                                    threat_confidence=0.99, detector_id="zscore", model_hash=None,
                                    calibration_hash=None, plant_time_s=20000.0, timeout_s=3.0)
            return "closed" if r is None else r.get("decision", {}).get("reason")
        r = authority.isolation_state(sp, "bus-634")
        return "closed" if not r.get("ok") and "signer_unreachable" in str(r.get("reason")) else r
    except authority.AuthorityUnavailable:
        return "closed"
if role == "operator":
    st = authority.isolation_state(sp, "bus-634")
    out["operator_may_read_isolation_state"] = bool(st.get("ok"))
    out["operator_cannot_authorize"] = refused_signer("authorize") == "peer_not_permitted"
else:
    import socket, struct
    def connect_then_closed(path):
        """The socket file admits this uid (connect succeeds), and the
        service then closes the connection unanswered: the refusal is the
        peer uid check, not file permissions."""
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3.0)
        try:
            s.connect(path)
        except OSError as e:
            return f"connect_failed: {e}"
        try:
            body = json.dumps({"op": "isolation_state", "node_id": "bus-634"}).encode()
            s.sendall(struct.pack(">I", len(body)) + body)
            return "closed" if s.recv(4) == b"" else "answered"
        except (ConnectionResetError, BrokenPipeError):
            return "closed"
        finally:
            s.close()
    out["intruder_connect_signer"] = connect_then_closed(sp)
    out["intruder_connect_dispatch"] = connect_then_closed(dp)
    out["undeclared_uid_refused_at_signer"] = refused_signer("authorize") == "closed" and \
        refused_signer("isolation_state") == "closed" and out["intruder_connect_signer"] == "closed"
    d = authority.dispatch(dp, {"v": 2, "action": "isolate_node"}, "00", timeout_s=3.0)
    out["undeclared_uid_refused_at_dispatch"] = (not d.get("ok")) and "dispatch_unreachable" in str(d.get("reason")) \
        and out["intruder_connect_dispatch"] == "closed"
    if not out["undeclared_uid_refused_at_dispatch"]:
        out["intruder_dispatch_reply"] = d
print(json.dumps(out))
'''
role_results = {}
INFO = ("intruder_connect_signer", "intruder_connect_dispatch")
for role, user in (("operator", operator_u), ("intruder", intruder_u)):
    rp = as_user(user, [sys.executable, "-c", role_probe, signer_sock, dispatch_sock, role])
    rout, _ = rp.communicate(timeout=60)
    try:
        role_results.update(json.loads(rout.strip().splitlines()[-1]))
        for k in INFO:
            if k in role_results:
                role_results[k] = role_results[k] == "closed"
    except Exception:
        role_results[f"{role}_probe_failed"] = False
        role_results[f"{role}_probe_output"] = rout
for p in (signer, dispatch):
    p.terminate()
logs = {n: p.communicate(timeout=10)[0] for n, p in (("signer", signer), ("dispatch", dispatch))}
try:
    result = json.loads(probe_out.strip().splitlines()[-1])
except Exception:
    print(json.dumps({"error": "probe failed", "probe": probe_out, "logs": logs}))
    sys.exit(1)
lines = open(applied).read().splitlines()
result["applied_exactly_once"] = len(lines) == 1 and json.loads(lines[0])["node_id"] == "bus-634"
result["dispatch_pinned_identity"] = "identity_pinned=True untrusted=None" in logs["dispatch"]
result.update(role_results)
try:
    result["dispatch_report_key_published"] = open(REPORT_PUB_OUT).read().strip() == REPORT_PUB
except OSError:
    result["dispatch_report_key_published"] = False
result["peer_check_enforced"] = "peer uid check off" not in logs["signer"] + logs["dispatch"]
DIAGNOSTIC = ("first_dispatch", "agent_report_reply", "intruder_dispatch_reply", "operator_probe_output",
              "intruder_probe_output")
result["passed"] = all(v for k, v in result.items() if k not in DIAGNOSTIC) and \
    not any(k in result for k in DIAGNOSTIC)
if not result["passed"]:
    result["logs"] = logs
print(json.dumps(result, indent=1))
sys.exit(0 if result["passed"] else 1)
