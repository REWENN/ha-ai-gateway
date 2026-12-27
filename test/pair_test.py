"""Exercise enrollment over TLS with isolated client and server directories."""
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection, HTTPSConnection
import importlib.util
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import tarfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "custom_components" / "ha_ai_gateway"))
import pairing


class PairTest(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.temp)
        self.client = self.root / "core"
        self.host = "local-ai-gateway"
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.host)])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(self.host)]), critical=False)
                .sign(key, hashes.SHA256()))
        (self.root / "fixture.key").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (self.root / "fixture.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.start()

    def start(self, fixture=Path(__file__).with_name("pair_fixture.mjs")):
        self.p = subprocess.Popen(["node", str(fixture), self.temp],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.stop, self.p)
        self.port = int(self.p.stdout.readline())

    @staticmethod
    def stop(p):
        if p.poll() is None:
            p.stdin.write("exit\n")
            p.stdin.close()
            p.wait(timeout=10)
        p.stdout.close()
        p.stdin.close()

    def ports(self):
        self.p.stdin.write("ports\n")
        self.p.stdin.flush()
        # Device-change audit records also share stdout. The fixture response has only port fields.
        for _ in range(32):
            answer = json.loads(self.p.stdout.readline())
            if set(answer) <= {"pair", "mcp"}:
                return answer
        self.fail("fixture port response missing")

    def request(self, path, owner="a", replace=False, body=None):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("POST" if path.endswith("enroll") or body is not None else "GET", path, body=body, headers={
                "X-Gateway-Request": "1", "X-Remote-User-Id": owner * 32,
                "X-Replace": "1" if replace else "0"})
            r = conn.getresponse()
            return r.status, r.read()
        finally:
            conn.close()

    def enroll(self, code, port, implementation=pairing):
        def connect(host, _, **kw):
            self.assertEqual(host, self.host)
            return HTTPSConnection("127.0.0.1", port, **kw)
        with patch.object(implementation, "HTTPSConnection", connect):
            self.assertEqual(implementation.enroll(self.client, code), self.host)

    def verify(self, ids=()):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(self.client / "server.crt"))
        ctx.load_cert_chain(self.client / "client.crt", self.client / "client.key")
        conn = HTTPSConnection(self.host, self.ports()["mcp"], context=ctx, timeout=5)
        connect = conn._create_connection
        conn._create_connection = lambda addr, *args: connect(("127.0.0.1", addr[1]), *args)
        try:
            conn.request("GET", "/v1/targets")
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            parsed = json.loads(response.read())
            rows = parsed if isinstance(parsed, list) else parsed["items"]
            self.assertEqual({row["id"] for row in rows}, set(ids))
        finally:
            conn.close()

    def test_clean_install_and_restart(self):
        self.assertEqual(self.request("/", owner="")[0], 403)
        self.assertIn(b"0.12.0", self.request("/")[1])
        self.assertIn(b"Generate code", self.request("/?lang=en")[1])
        self.assertIn("Получить код".encode(), self.request("/setup?lang=ru")[1])
        self.assertEqual(self.request("/setup?lang=ru", owner="")[0], 403)
        code = json.loads(self.request("/v1/enroll")[1])["code"]
        port = self.ports()["pair"]
        with self.assertRaises(ValueError):
            self.enroll(code.replace(code.split(".")[1], "0" * 64), port)
        with self.assertRaises(ValueError):
            self.enroll(code[:-1] + ("1" if code[-1] != "1" else "0"), port)
        self.enroll(code, port)
        self.verify()
        self.assertEqual(self.request("/v1/enroll", "b", True)[0], 403)
        self.assertEqual(self.request("/v1/enroll")[0], 409)
        self.assertNotIn("pair", self.ports())
        self.assertEqual(json.loads(self.request("/v1/devices")[1])["home"], "read")
        self.assertIn(b"Add device", self.request("/?lang=en")[1])
        self.assertIn("Добавить устройство".encode(), self.request("/?lang=ru")[1])
        self.assertIn(b"Pairing again", self.request("/setup?lang=en")[1])
        self.stop(self.p)
        self.start()
        self.verify()
        self.assertEqual(self.request("/v1/paired")[1], b"yes")
        new = json.loads(self.request("/v1/enroll", replace=True)[1])["code"]
        with self.assertRaises(ValueError):
            self.enroll(code, self.ports()["pair"])
        self.enroll(new, self.ports()["pair"])
        self.verify()
        pairing.remove_pair(self.client)
        self.assertFalse(self.client.exists())

    def test_release_090_data_upgrades_without_pairing_again(self):
        upstream = "f0c544bedb763bbc2cb63f0c9113f6c120df0854"  # released tag 0.9.0
        repo = Path(__file__).resolve().parents[1]
        previous = self.root / "release-090"
        previous.mkdir()
        # A shallow CI checkout may lack the old object; fetch this immutable revision in CI first.
        with subprocess.Popen(
            ["git", "-C", str(repo), "archive", upstream, "ai_gateway",
             "custom_components/ha_ai_gateway/pairing.py", "test/pair_fixture.mjs"],
            stdout=subprocess.PIPE,
        ) as process:
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                archive.extractall(path=previous, filter="data")
            self.assertEqual(process.wait(), 0)
        spec = importlib.util.spec_from_file_location(
            "haig_pairing_090", previous / "custom_components" / "ha_ai_gateway" / "pairing.py"
        )
        old_pairing = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(old_pairing)
        self.stop(self.p)
        self.start(previous / "test" / "pair_fixture.mjs")
        self.assertIn(b"0.9.0", self.request("/")[1])
        code = json.loads(self.request("/v1/enroll")[1])["code"]
        self.enroll(code, self.ports()["pair"], old_pairing)

        def config(data):
            status, body = self.request("/v1/devices", body=json.dumps(data))
            self.assertEqual(status, 200)
            return json.loads(body)

        snapshot = json.loads(self.request("/v1/devices")[1])
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.root / "old-host")],
                       check=True, capture_output=True)
        host_key = " ".join((self.root / "old-host.pub").read_text().split()[:2])
        for name, shared in (("shared_box", True), ("split_box", False)):
            snapshot = config({"op": "add", "rev": snapshot["rev"], "id": name, "label": name,
                               "type": "ssh", "mode": "approval", "actions": ["uptime"], "files": ["note"],
                               "commands": [], "auth": "generated", "host": "127.0.0.1",
                               "port": 2222, "user": "fixture", "hostKey": host_key, "shared": shared})
        snapshot = config({"op": "add", "rev": snapshot["rev"], "id": "test_room", "label": "Room",
                           "type": "native", "mode": "read", "entity": "sensor.fixture",
                           "actions": ["state"], "files": [], "commands": []})
        ids = ("shared_box", "split_box", "test_room")
        self.verify(ids)
        self.stop(self.p)
        # Compare identities byte-for-byte, but never include private material in assertions/output.
        def identities():
            import hashlib
            files = [self.root / "pair.json", *self.client.iterdir()]
            files += [p for p in (self.root / "haig-devices").glob("*/*") if p.is_file()]
            return {p.relative_to(self.root): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}

        old_identities = identities()
        self.assertGreaterEqual(len(old_identities), 10)
        self.start()
        self.verify(ids)
        self.assertTrue(identities() == old_identities, "stored identities were replaced")
        self.assertEqual(self.request("/v1/paired")[1], b"yes")
        self.assertEqual(self.request("/v1/enroll", owner="b", replace=True)[0], 403)
        snapshot = json.loads(self.request("/v1/devices")[1])
        rows = {r["id"]: r for r in snapshot["rows"]}
        self.assertTrue(rows["shared_box"]["shared"])
        self.assertFalse(rows["split_box"]["shared"])
        self.assertEqual(rows["shared_box"]["files"], ["note"])
        self.assertEqual(rows["split_box"]["mode"], "approval")
        self.assertEqual(rows["test_room"]["entity"], "sensor.fixture")
        self.assertFalse(any(row.get("access") or row.get("sourceDdns") for row in rows.values()))


if __name__ == "__main__":
    unittest.main()
