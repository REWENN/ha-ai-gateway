"""Exercise enrollment over TLS with isolated client and server directories."""
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection, HTTPSConnection
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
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

    def start(self):
        self.p = subprocess.Popen(["node", str(Path(__file__).with_name("pair_fixture.mjs")), self.temp],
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
        return json.loads(self.p.stdout.readline())

    def request(self, path, owner="a", replace=False):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("POST" if path.endswith("enroll") else "GET", path, headers={
                "X-Gateway-Request": "1", "X-Remote-User-Id": owner * 32,
                "X-Replace": "1" if replace else "0"})
            r = conn.getresponse()
            return r.status, r.read()
        finally:
            conn.close()

    def enroll(self, code, port):
        def connect(host, _, **kw):
            self.assertEqual(host, self.host)
            return HTTPSConnection("127.0.0.1", port, **kw)
        with patch.object(pairing, "HTTPSConnection", connect):
            self.assertEqual(pairing.enroll(self.client, code), self.host)

    def verify(self):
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
            self.assertEqual(json.loads(response.read()), [])
        finally:
            conn.close()

    def test_clean_install_and_restart(self):
        self.assertEqual(self.request("/", owner="")[0], 403)
        self.assertIn(b"0.10.0", self.request("/")[1])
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


if __name__ == "__main__":
    unittest.main()
