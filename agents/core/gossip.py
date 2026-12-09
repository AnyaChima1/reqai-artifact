"""Signed, rate-limited threat-intelligence gossip between sites (PLAN.md WS9, DP7).

Off the reflex path by construction: an accepted alert is handed to a
callback (audit record, recovery and supervisor context), never to the
reflex graph, so a flood or a forged alert can at most add audit records.

Message: {v, topic, origin, seq, issued_at, indicator, signature}; the
origin signs the canonical body with its gossip key. A receiver accepts a
message only if
  1. it is at most MAX_MESSAGE_BYTES,
  2. the origin is in its trust registry and the signature verifies,
  3. issued_at is a finite number (not a bool, round-3 review finding 7:
     NaN compared False with both bounds and passed the freshness check)
     within max_age_s of now (and not in the future),
  4. seq is new for that origin: above the highest accepted seq, or inside
     the reorder window below it and not seen before (replay),
  5. the origin is within its rate limit (token bucket).
Rejections are counted by reason.

Sequence numbers start at time.time_ns() when a signer is created and
count up by one, so an origin that restarts starts above every seq it used
before and is not silenced as a replay (round-3 review finding: seq used to
restart at 1). Messages may arrive out of order: any unseen seq within
`window` of the highest accepted one is accepted.

Transport: libp2p FloodSub (py-libp2p 0.7, trio), run in a background
thread by `GossipNode`. The validator is registered as the pubsub topic
validator, so a message that fails it is neither delivered nor forwarded
to other peers. Messages forwarded by a peer outside the peer allowlist
are refused the same way. Each connect, publish and callback runs in its
own try block: one failing peer or callback never stops the node.

Site service entry point: `start_from_manifest(manifest, on_alert)`. The
gossip key and the trust file are opened with O_NOFOLLOW and checked with
fstat on the open descriptor (authority.read_checked_file): the key must be
this user's with mode 0600, the trust file this user's or root's and not
writable by group or others (finding 7: the trust file was read unchecked,
so anyone who could write it could add a trusted origin).
"""
from __future__ import annotations

import json
import logging
import math
import os
import queue
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

logger = logging.getLogger(__name__)

TOPIC = "daaisa.threat_intel"
MAX_MESSAGE_BYTES = 16 * 1024
BODY_FIELDS = ("v", "topic", "origin", "seq", "issued_at", "indicator")
DEFAULT_WINDOW = 1024
CONNECT_ATTEMPTS = 5


def _canonical(msg: dict) -> bytes:
    return json.dumps({k: msg.get(k) for k in BODY_FIELDS}, sort_keys=True, separators=(",", ":")).encode()


class GossipSigner:
    def __init__(self, origin: str, private_key: Ed25519PrivateKey | None = None, seq_start: int | None = None):
        self.origin = origin
        self.private_key = private_key or Ed25519PrivateKey.generate()
        self._seq = time.time_ns() if seq_start is None else int(seq_start)
        self._lock = threading.Lock()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.private_key.public_key()

    def make(self, indicator: dict, topic: str = TOPIC) -> bytes:
        with self._lock:
            self._seq += 1
            seq = self._seq
        msg = {"v": 1, "topic": topic, "origin": self.origin, "seq": seq, "issued_at": time.time(),
               "indicator": indicator}
        msg["signature"] = self.private_key.sign(_canonical(msg)).hex()
        return json.dumps(msg).encode()


@dataclass
class _Bucket:
    tokens: float
    updated: float


@dataclass
class _SeqWindow:
    high: int
    seen: set


@dataclass
class GossipValidator:
    trusted: dict  # origin -> Ed25519PublicKey
    max_age_s: float = 30.0
    rate_per_s: float = 5.0
    burst: float = 20.0
    window: int = DEFAULT_WINDOW
    seqs: dict = field(default_factory=dict)        # origin -> _SeqWindow
    buckets: dict = field(default_factory=dict)
    rejected: dict = field(default_factory=dict)
    accepted: int = 0

    def __post_init__(self):
        self._lock = threading.Lock()

    @property
    def last_seq(self) -> dict:
        return {o: w.high for o, w in self.seqs.items()}

    def _reject(self, reason: str):
        self.rejected[reason] = self.rejected.get(reason, 0) + 1
        return None, reason

    def check(self, raw: bytes, now: float | None = None):
        """(message, None) if accepted, else (None, reason). Never raises:
        any malformed field is a rejection (security review: a crafted
        message used to be able to crash the reader)."""
        with self._lock:
            try:
                return self._check(raw, now)
            except Exception:
                return self._reject("malformed")

    def _seq_is_new(self, origin: str, seq: int) -> bool:
        w = self.seqs.get(origin)
        if w is None or seq > w.high:
            return True
        return seq > w.high - self.window and seq not in w.seen

    def _mark(self, origin: str, seq: int) -> None:
        w = self.seqs.get(origin)
        if w is None:
            self.seqs[origin] = _SeqWindow(seq, {seq})
            return
        w.seen.add(seq)
        if seq > w.high:
            w.high = seq
            floor = w.high - self.window
            w.seen = {s for s in w.seen if s > floor}

    def _check(self, raw: bytes, now: float | None = None):
        now = time.time() if now is None else now
        if len(raw) > MAX_MESSAGE_BYTES:
            return self._reject("too_large")
        try:
            msg = json.loads(raw)
        except ValueError:
            return self._reject("malformed")
        if not isinstance(msg, dict) or msg.get("v") != 1:
            return self._reject("malformed")
        key = self.trusted.get(msg.get("origin"))
        if key is None:
            return self._reject("untrusted_origin")
        try:
            key.verify(bytes.fromhex(msg.get("signature", "")), _canonical(msg))
        except (InvalidSignature, ValueError, TypeError):
            return self._reject("bad_signature")
        issued = msg.get("issued_at")
        if isinstance(issued, bool) or not isinstance(issued, (int, float)) or not math.isfinite(issued):
            return self._reject("malformed")
        age = now - float(issued)
        if not (-2.0 <= age <= self.max_age_s):
            return self._reject("stale_or_future")
        origin, seq = msg["origin"], msg.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq <= 0:
            return self._reject("malformed")
        if not self._seq_is_new(origin, seq):
            return self._reject("replay")
        b = self.buckets.get(origin) or _Bucket(self.burst, now)
        b.tokens = min(self.burst, b.tokens + (now - b.updated) * self.rate_per_s)
        b.updated = now
        if b.tokens < 1.0:
            self.buckets[origin] = b
            return self._reject("rate_limited")
        b.tokens -= 1.0
        self.buckets[origin] = b
        self._mark(origin, seq)
        self.accepted += 1
        return msg, None


class GossipNode:
    """libp2p FloodSub peer in a background thread. publish() queues a raw
    message; received messages are validated (as the pubsub topic validator,
    so invalid ones are not forwarded) and accepted ones passed to
    on_alert(msg). on_alert must not block for long; it runs in the node's
    reader. Never call on_alert work that blocks the reflex.

    allowed_peers: libp2p peer ids (base58) allowed to forward messages to
    this node and to be dialled; None allows any peer (the origin trust
    registry still applies to every message)."""

    def __init__(self, validator: GossipValidator, on_alert, listen_port: int = 0, topic: str = TOPIC,
                 listen_host: str = "127.0.0.1", allowed_peers: set[str] | None = None,
                 start_timeout_s: float = 30.0):
        self.validator, self.on_alert, self.topic = validator, on_alert, topic
        self.listen_host, self.listen_port = listen_host, listen_port
        self.allowed_peers = set(allowed_peers) if allowed_peers is not None else None
        self.origin: str | None = None
        self._out: queue.Queue = queue.Queue(maxsize=10000)
        self._connect: queue.Queue = queue.Queue()
        self._accepted: OrderedDict = OrderedDict()       # (origin, seq) passed the topic validator
        self.errors: dict[str, int] = {}
        self.last_error: str | None = None
        self.addr: str | None = None
        self.peer_id: str | None = None
        self._ready = threading.Event()
        self._failed: BaseException | None = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="daaisa-gossip", daemon=True)
        self._thread.start()
        if not self._ready.wait(start_timeout_s):
            raise TimeoutError("gossip node did not start")
        if self._failed is not None:
            raise RuntimeError(f"gossip node failed to start: {self._failed}") from self._failed

    # --- hooks used by the trio loop (plain Python, tested on their own) ---
    def _error(self, what: str, e: BaseException) -> None:
        self.errors[what] = self.errors.get(what, 0) + 1
        self.last_error = f"{what}: {e!r}"
        logger.warning("gossip %s failed: %r", what, e)

    def _peer_allowed(self, peer_id: str) -> bool:
        return self.allowed_peers is None or peer_id in self.allowed_peers

    def topic_validator(self, forwarder: str, data: bytes, local: bool) -> bool:
        """The pubsub topic validator body. True delivers and forwards the
        message; False drops it here (not delivered, not forwarded)."""
        if not local and not self._peer_allowed(forwarder):
            self.validator.rejected["peer_not_allowed"] = self.validator.rejected.get("peer_not_allowed", 0) + 1
            return False
        msg, _ = self.validator.check(data)
        if msg is not None:
            self._accepted[(msg["origin"], msg["seq"])] = True
            while len(self._accepted) > 4096:
                self._accepted.popitem(last=False)
            return True
        return local     # our own publish is forwarded; each peer validates it for itself

    def deliver(self, data: bytes) -> None:
        """Reader body: hands a validated message to on_alert; an exception
        in on_alert is counted, never propagated."""
        try:
            msg = json.loads(data)
            if self._accepted.pop((msg.get("origin"), msg.get("seq")), None) is None:
                return
            if msg.get("origin") == self.origin:
                return
            self.on_alert(msg)
        except Exception as e:
            self._error("on_alert", e)

    # --- the node ---------------------------------------------------------
    def _run(self):
        try:
            import trio
            from libp2p import new_host
            from libp2p.peer.peerinfo import info_from_p2p_addr
            from libp2p.pubsub.floodsub import FloodSub
            from libp2p.pubsub.pubsub import Pubsub
            from libp2p.tools.anyio_service import background_trio_service
            from multiaddr import Multiaddr
        except Exception as e:
            self._failed = e
            self._ready.set()
            return

        async def main():
            host = new_host()
            my_id = host.get_id()
            pubsub = Pubsub(host, FloodSub(protocols=["/floodsub/1.0.0"]))

            def validate(forwarder, msg) -> bool:
                try:
                    return self.topic_validator(forwarder.pretty() if hasattr(forwarder, "pretty") else str(forwarder),
                                                msg.data, local=(forwarder == my_id))
                except Exception as e:
                    self._error("validator", e)
                    return False

            async with host.run(listen_addrs=[Multiaddr(f"/ip4/{self.listen_host}/tcp/{self.listen_port}")]):
                async with background_trio_service(pubsub):
                    await pubsub.wait_until_ready()
                    pubsub.set_topic_validator(self.topic, validate, False)
                    sub = await pubsub.subscribe(self.topic)
                    self.addr = f"{host.get_addrs()[0]}"
                    self.peer_id = my_id.pretty()
                    if "/p2p/" not in self.addr:
                        self.addr += f"/p2p/{self.peer_id}"
                    self._ready.set()

                    async def reader():
                        while not self._stop.is_set():
                            try:
                                with trio.move_on_after(0.2):
                                    m = await sub.get()
                                    self.deliver(m.data)
                            except trio.Cancelled:
                                raise
                            except Exception as e:
                                self._error("reader", e)
                                await trio.sleep(0.05)

                    async def dial(peer: str, attempt: int):
                        try:
                            info = info_from_p2p_addr(Multiaddr(peer))
                            if not self._peer_allowed(info.peer_id.pretty()):
                                self._error("connect", PermissionError(f"peer {info.peer_id.pretty()} not allowed"))
                                return
                            await host.connect(info)
                        except Exception as e:
                            self._error("connect", e)
                            if attempt + 1 < CONNECT_ATTEMPTS and not self._stop.is_set():
                                await trio.sleep(min(0.5 * 2 ** attempt, 10.0))
                                self._connect.put((peer, attempt + 1))

                    async with trio.open_nursery() as n:
                        n.start_soon(reader)
                        while not self._stop.is_set():
                            try:
                                item = self._connect.get_nowait()
                                peer, attempt = item if isinstance(item, tuple) else (item, 0)
                                n.start_soon(dial, peer, attempt)
                            except queue.Empty:
                                pass
                            try:
                                raw = self._out.get_nowait()
                            except queue.Empty:
                                await trio.sleep(0.01)
                                continue
                            try:
                                await pubsub.publish(self.topic, raw)
                            except Exception as e:
                                self._error("publish", e)
                        n.cancel_scope.cancel()

        try:
            trio.run(main)
        except BaseException as e:    # start-up failure (bad listen address, port in use)
            if not self._ready.is_set():
                self._failed = e
                self._ready.set()
            else:
                self._error("node", e)

    @property
    def alive(self) -> bool:
        return self._thread.is_alive()

    def connect(self, peer_addr: str) -> None:
        self._connect.put((peer_addr, 0))

    def publish(self, raw: bytes) -> None:
        try:
            self._out.put_nowait(raw)
        except queue.Full as e:
            self._error("publish_queue_full", e)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(5)


# --- site service entry point ----------------------------------------------------

def _load_or_create_key(path: str) -> Ed25519PrivateKey:
    from agents.core.authority import read_checked_file
    if os.path.lexists(path):
        text, _ = read_checked_file(path, "gossip key", owners=(os.getuid(),), forbid_bits=0o077)
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text.strip()))
    key = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key.private_bytes_raw().hex())
    return key


def _trusted_from_manifest(manifest) -> dict:
    trusted: dict[str, Ed25519PublicKey] = {}
    table = manifest.get("gossip.trusted") or {}
    trust_file = manifest.get("gossip.trust_file")
    if trust_file:
        path = os.path.expanduser(str(trust_file))
        if not os.path.isabs(path):
            from agents.core.manifest import REPO_ROOT
            path = str(REPO_ROOT / path)
        from agents.core.authority import read_checked_file
        text, _ = read_checked_file(path, "gossip trust file", forbid_bits=0o022)
        loaded = json.loads(text)
        if not isinstance(loaded, dict):
            raise ValueError(f"gossip trust file {path} must hold an object of origin -> public key")
        table = {**loaded, **table}
    for origin, hexkey in table.items():
        trusted[str(origin)] = Ed25519PublicKey.from_public_bytes(bytes.fromhex(str(hexkey)))
    return trusted


class GossipService:
    """A running gossip node for one site: its signer, validator and node."""

    def __init__(self, signer: GossipSigner, validator: GossipValidator, node: GossipNode):
        self.signer, self.validator, self.node = signer, validator, node

    def publish(self, indicator: dict) -> None:
        self.node.publish(self.signer.make(indicator))

    def status(self) -> dict:
        return {"addr": self.node.addr, "alive": self.node.alive, "accepted": self.validator.accepted,
                "rejected": dict(self.validator.rejected), "errors": dict(self.node.errors)}

    def close(self) -> None:
        self.node.close()


def start_from_manifest(manifest, on_alert) -> GossipService:
    """Starts this site's gossip node from its manifest [gossip] section:

      listen_host     default "127.0.0.1" (dev); a deployment sets the site's WAN address
      listen_port     default 0 (ephemeral)
      origin          default the site name
      key_file        default "gossip.key" in the private runtime dir (created 0600)
      trusted         table origin -> hex Ed25519 public key
      trust_file      JSON file with the same table (merged; `trusted` wins)
      peers           list of multiaddrs (/ip4/../tcp/../p2p/<id>) to dial
      allowed_peers   list of libp2p peer ids allowed to forward and be dialled;
                      default: the ids in `peers` if any are given, else any peer
      max_age_s, rate_per_s, burst, window   validator limits (30, 5, 20, 1024)

    The site's own origin is added to the trust registry with its own key."""
    from agents.core.manifest import private_runtime_dir
    g = manifest.section("gossip")
    key_file = str(g.get("key_file", "gossip.key"))
    if not os.path.isabs(key_file):
        key_file = str(private_runtime_dir(manifest) / key_file)
    signer = GossipSigner(str(g.get("origin", manifest.name)), _load_or_create_key(key_file))
    trusted = _trusted_from_manifest(manifest)
    trusted.setdefault(signer.origin, signer.public_key)
    validator = GossipValidator(trusted, max_age_s=float(g.get("max_age_s", 30.0)),
                                rate_per_s=float(g.get("rate_per_s", 5.0)), burst=float(g.get("burst", 20.0)),
                                window=int(g.get("window", DEFAULT_WINDOW)))
    peers = [str(p) for p in g.get("peers", [])]
    allowed = g.get("allowed_peers")
    if allowed is None and peers:
        allowed = [p.rsplit("/p2p/", 1)[1] for p in peers if "/p2p/" in p]
    node = GossipNode(validator, on_alert, listen_port=int(g.get("listen_port", 0)),
                      listen_host=str(g.get("listen_host", "127.0.0.1")),
                      allowed_peers=set(allowed) if allowed is not None else None)
    node.origin = signer.origin
    for p in peers:
        node.connect(p)
    return GossipService(signer, validator, node)
