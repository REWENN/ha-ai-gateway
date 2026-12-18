#!/usr/bin/env python3
"""Optional stand-alone HA source-DDNS helper. POSIX/OpenSSH, one user/key, IPv4 only.
No firewall/sshd changes, shell, subprocesses or privileged operations. See SOURCE_DDNS.md.
"""
import argparse
from base64 import b64decode
from contextlib import contextmanager
import datetime as dt
import fcntl
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import ssl
import stat
import tempfile
import threading
import time

LEGACY_TAG = "# HAIG-SOURCE-DDNS/1 "
TAG = "# HAIG-SOURCE-DDNS/2 "
KEYFILE = "authorized_keys"
WINDOW = 120
# Candidate is proof-only: no client-supplied command (even valid privileged SSH) can run before commit.
LEGACY_PROOF = 'echo "$SSH_CONNECTION"; /bin/cat -- "$HOME/.haig-ddns/proof"'
PROOF_COMMAND = ('if [ "$SSH_ORIGINAL_COMMAND" != haig-ddns-proof-v2 ]; then exit 84; fi; '
                 'echo HAIG_DDNS_PROOF/2; ' + LEGACY_PROOF)
DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
PROOF_TOKEN = re.compile(r"haig-proof-v2-[a-f0-9]{64}\Z")
USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")


class Denied(Exception):
    """Only these short diagnostic codes may reach HTTP responses."""


def need(v, msg):
    if not v:
        raise Denied(msg)


def global4(raw):
    need(isinstance(raw, str), "PUBLIC_IPV4_REQUIRED")
    try:
        addr = ipaddress.IPv4Address(raw)
        need(addr.is_global and not addr.is_multicast and not addr.is_reserved and not addr.is_unspecified,
             "PUBLIC_IPV4_REQUIRED")
        return str(addr)
    except (ValueError, TypeError):
        raise Denied("PUBLIC_IPV4_REQUIRED") from None


def number(v, lo, hi):
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def config(cfg):
    need(isinstance(cfg, dict) and set(cfg) == {"source_name", "ssh_user", "ssh_port", "ssh_public_key",
         "initial_ipv4", "recovery_verified", "listen_ipv4", "listen_port", "certificate", "private_key",
         "client_ca", "client_sha256"}, "CONFIG")
    name = cfg["source_name"]
    need(isinstance(name, str) and DOMAIN.fullmatch(name) and isinstance(cfg["ssh_user"], str)
         and USER.fullmatch(cfg["ssh_user"]) and cfg["ssh_user"] not in ("root", "nobody")
         and number(cfg["ssh_port"], 1, 65535) and number(cfg["listen_port"], 1024, 65535)
         and cfg["listen_port"] != cfg["ssh_port"] and cfg["recovery_verified"] is True, "CONFIG")
    need(isinstance(cfg["client_sha256"], str) and HEX.fullmatch(cfg["client_sha256"]), "CONFIG")
    key = cfg["ssh_public_key"]
    need(isinstance(key, str) and re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", key), "CONFIG")
    try:
        blob = b64decode(key.split()[1], validate=True)
        need(len(blob) == 51 and blob.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"), "CONFIG")
        ipaddress.IPv4Address(cfg["listen_ipv4"])
    except (ValueError, TypeError):
        raise Denied("CONFIG") from None
    global4(cfg["initial_ipv4"])
    need(all(isinstance(cfg[k], str) and Path(cfg[k]).is_absolute()
             for k in ("certificate", "private_key", "client_ca")), "CONFIG")
    return cfg


def utc(seconds):
    return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).strftime("%Y%m%d%H%M%SZ")


def render(cfg, state, *, legacy=False):
    # The first line is the only persistent state; a single rename activates it and the exact key rules together.
    key = cfg["ssh_public_key"]
    peer = global4(state["current"])
    need(state.get("policy") == policy_id(cfg), "POLICY_CHANGED")
    result = (LEGACY_TAG if legacy else TAG) + json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n"
    result += f'restrict,from="{peer}" {key} haig-source-current\n'
    p = state["pending"]
    if p is not None:
        need(set(p) == {"peer", "ticket", "hash", "expires"} and HEX.fullmatch(p["ticket"]) and
             HEX.fullmatch(p["hash"]) and number(p["expires"], 1, 4102444799), "STATE_INVALID")
        peer = global4(p["peer"])
        forced = (LEGACY_PROOF if legacy else PROOF_COMMAND).replace(chr(34), chr(92) + chr(34))
        result += f'restrict,from="{peer}",expiry-time="{utc(p["expires"])}",command="{forced}" {key} haig-source-candidate\n'
    return result


def policy_id(cfg):
    return hashlib.sha256(json.dumps([cfg[k] for k in ("source_name", "ssh_user", "ssh_port", "ssh_public_key",
        "client_sha256")], separators=(",", ":")).encode()).hexdigest()


def write_private(path, data):
    fd, tmp = tempfile.mkstemp(prefix=".haig-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def resolve4(name):
    try:
        return {r[4][0] for r in socket.getaddrinfo(name + ".", None, socket.AF_INET, socket.SOCK_STREAM)}
    except OSError:
        raise Denied("DNS_UNAVAILABLE") from None


class Policy:
    def __init__(self, cfg, directory, resolver=resolve4, clock=time.time):
        self.cfg, self.dir, self.resolve, self.clock = config(cfg), Path(directory), resolver, clock
        self.lock = threading.Lock()

    def initialize(self):
        # Refuse adoption of a pre-existing directory, keyfile or unrelated rules.
        self.dir.mkdir(mode=0o700, exist_ok=False)
        write_private(self.dir / "lock", "")
        self.store({"policy": policy_id(self.cfg), "current": self.cfg["initial_ipv4"], "pending": None})

    def check_dir(self):
        st = self.dir.lstat()
        need(stat.S_ISDIR(st.st_mode) and not st.st_mode & 0o077 and st.st_uid == os.geteuid(), "UNSAFE_STORAGE")

    @contextmanager
    def serialized(self):
        self.check_dir()
        with self.lock:
            fd = os.open(self.dir / "lock", os.O_RDONLY | os.O_NOFOLLOW)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                os.close(fd)

    def _read(self, allow_legacy=False):
        f = self.dir / KEYFILE
        st = f.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o077
             and st.st_size < 4096, "UNSAFE_STORAGE")
        body = f.read_text(encoding="ascii")
        try:
            line = body.split("\n", 1)[0]
            legacy = line.startswith(LEGACY_TAG)
            need(not legacy or allow_legacy, "HELPER_INCOMPATIBLE")
            prefix = LEGACY_TAG if legacy else TAG
            need(line.startswith(prefix), "UNMANAGED_FILE")
            state = json.loads(line[len(prefix):])
            need(set(state) == {"current", "policy", "pending"} and
                 body == render(self.cfg, state, legacy=legacy), "UNMANAGED_FILE")
            return state, legacy
        except (ValueError, TypeError, KeyError, OverflowError):
            raise Denied("UNMANAGED_FILE") from None

    def state(self):
        return self._read()[0]

    def upgrade(self):
        """On start, replace only a canonical V1 file; discard its unfinished candidate."""
        with self.serialized():
            state, legacy = self._read(allow_legacy=True)
            if legacy:
                self.store({**state, "pending": None})
                self.clear_proof()

    def store(self, state):
        write_private(self.dir / KEYFILE, render(self.cfg, state))

    def clear_proof(self):
        try:
            (self.dir / "proof").unlink(missing_ok=True)
        except OSError:
            pass  # The committed state already invalidates this token even if cleanup failed.

    def handle(self, op, peer, data):
        need(op in ("check", "stage", "commit"), "BAD_REQUEST")
        peer = global4(peer)
        fields = {"source", "user", "port", "key_sha256"} | ({"ticket", "proof"} if op == "commit" else set())
        need(isinstance(data, dict) and set(data) == fields, "BAD_REQUEST")
        fp = hashlib.sha256(b64decode(self.cfg["ssh_public_key"].split()[1])).hexdigest()
        need(data["source"] == self.cfg["source_name"] and data["user"] == self.cfg["ssh_user"]
             and number(data["port"], 1, 65535) and data["port"] == self.cfg["ssh_port"]
             and data["key_sha256"] == fp, "BINDING_MISMATCH")
        started = time.monotonic()
        answers = self.resolve(self.cfg["source_name"])
        need(time.monotonic() - started <= 6, "DNS_UNAVAILABLE")
        need(len(answers) == 1, "DNS_AMBIGUOUS" if answers else "DNS_UNAVAILABLE")
        dns = global4(next(iter(answers)))
        if op != "check":
            need(dns == peer, "DNS_MISMATCH")
        with self.serialized():
            s = self.state()
            now = int(self.clock())
            result = {"observed": peer, "matched": dns == peer, "protocol": 2}
            p = s["pending"]
            until = p["expires"] if p and p["expires"] > now else None
            if op == "check":
                if dns != peer:
                    return {**result, "state": "mismatch", "resolved": dns, "pending_until": until}
                return {**result, "state": "verified", "active": peer == s["current"], "pending_until": until}
            if op == "stage":
                if peer == s["current"]:
                    return {**result, "state": "unchanged", "pending_until": until}
                if p and p["expires"] > now:
                    need(p["peer"] == peer, "BUSY")
                else:
                    # Only SSH can read this bearer. The mTLS response never carries it.
                    proof = "haig-proof-v2-" + secrets.token_hex(32)
                    p = {"peer": peer, "ticket": secrets.token_hex(32), "hash": hashlib.sha256(proof.encode()).hexdigest(),
                         "expires": now + WINDOW}
                    write_private(self.dir / "proof", proof + "\n")
                    self.store({**s, "pending": p})
                return {**result, "state": "candidate", "ticket": p["ticket"], "expires": p["expires"]}
            need(p and p["peer"] == peer and now < p["expires"] and isinstance(data["ticket"], str)
                 and HEX.fullmatch(data["ticket"]) and hmac.compare_digest(p["ticket"], data["ticket"])
                 and isinstance(data["proof"], str) and PROOF_TOKEN.fullmatch(data["proof"]) and
                 hmac.compare_digest(p["hash"], hashlib.sha256(data["proof"].encode()).hexdigest()), "PROOF_REJECTED")
            self.store({"policy": s["policy"], "current": peer, "pending": None})
            self.clear_proof()
            return {**result, "state": "rotated"}


class Endpoint(BaseHTTPRequestHandler):
    server_version = "HAIG"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass  # Certificate material, proofs and request payloads must not be logged.

    def reply(self, status, data):
        raw = json.dumps(data, separators=(",", ":")).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        try:
            cert = self.connection.getpeercert(binary_form=True)
            # Parse only bounded framing before consuming the body. An early close with unread TLS
            # application data can discard the 403 before the client receives it (TCP reset).
            need(self.headers.get("Transfer-Encoding") is None, "BAD_REQUEST")
            lengths = self.headers.get_all("Content-Length", [])
            need(len(lengths) == 1 and re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0])
                 and int(lengths[0]) <= 1024, "BAD_REQUEST")
            raw = self.rfile.read(int(lengths[0]))
            need(len(raw) == int(lengths[0]), "BAD_REQUEST")
            need(cert and hmac.compare_digest(hashlib.sha256(cert).hexdigest(),
                 self.server.policy.cfg["client_sha256"]), "CLIENT_DENIED")
            op = {"/v2/check": "check", "/v2/stage": "stage", "/v2/commit": "commit"}.get(self.path)
            need(op and not any(k.lower() in ("forwarded", "x-real-ip", "cf-connecting-ip", "proxy")
                 or k.lower().startswith("x-forwarded-") for k in self.headers), "BAD_REQUEST")
            try:
                body = json.loads(raw)
            except (ValueError, UnicodeError):
                raise Denied("BAD_REQUEST") from None
            self.reply(200, self.server.policy.handle(op, self.client_address[0], body))
        except Denied as exc:
            self.reply(403, {"error": str(exc)})
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            self.reply(503, {"error": "UNAVAILABLE"})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, addr, policy, trust):
        self.policy, self.trust, self.slots = policy, trust, threading.BoundedSemaphore(12)
        super().__init__(addr, Endpoint)

    def process_request(self, sock, addr):
        if not self.slots.acquire(False):
            self.shutdown_request(sock)
            return
        try:
            super().process_request(sock, addr)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, sock, addr):
        try:
            sock.settimeout(8)
            with self.trust.wrap_socket(sock, server_side=True) as tls:
                self.finish_request(tls, addr)
        except (OSError, ssl.SSLError):
            pass
        finally:
            self.shutdown_request(sock)
            self.slots.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--init", action="store_true", help="initialize new, isolated namespace only")
    args = parser.parse_args()
    st = args.config.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022, "ROOT_CONFIG_REQUIRED")
    cfg = config(json.loads(args.config.read_text()))
    account = pwd.getpwnam(cfg["ssh_user"])
    need(os.geteuid() != 0 and os.geteuid() == account.pw_uid, "RUN_AS_CONFIGURED_USER")
    p = Policy(cfg, Path(account.pw_dir) / ".haig-ddns")
    if args.init:
        p.initialize()
        return
    p.upgrade()  # Preserve only the last committed address from a previous helper.
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_cert_chain(cfg["certificate"], cfg["private_key"])
    tls.load_verify_locations(cafile=cfg["client_ca"])
    with Server((cfg["listen_ipv4"], cfg["listen_port"]), p, tls) as server:
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, Denied) as error:
        raise SystemExit("Source DDNS failed: " + (str(error) if isinstance(error, Denied) else "check configuration")) from None
