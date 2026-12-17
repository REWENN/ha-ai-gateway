"""Pin the app certificate before sending a one-use enrollment token."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
import secrets
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


HOST = r"(?:local|[a-f0-9]{8})-ai-gateway"


def _identity():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ha-ai-gateway-mcp")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=730))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()),
            cert.public_bytes(serialization.Encoding.PEM).decode("ascii"))


def enroll(directory: Path, code: str):
    """Call in executor. Limit the connection to the app host and a pinned TLS peer."""
    if not re.fullmatch(HOST + r"\.[0-9a-f]{64}\.[0-9a-f]{48}", code):
        raise ValueError("Invalid pairing code")
    host, pin, token = code.split(".")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    key, client = _identity()
    full = secrets.token_hex(32)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    # The code from Ingress carries a SHA256 pin for this self-signed certificate.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    conn = HTTPSConnection(host, 8445, context=context, timeout=10)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp)
        try:
            conn.connect()
            conn.auto_open = False
            der = conn.sock.getpeercert(binary_form=True)
            if not hmac.compare_digest(sha256(der).hexdigest(), pin):
                raise ValueError("Certificate mismatch")
            files = {"server.crt": ssl.DER_cert_to_PEM_cert(der).encode("ascii"),
                     "client.crt": client.encode("ascii"), "client.key": key, "full.key": full.encode("ascii")}
            for name, value in files.items():
                with (path / name).open("xb") as output:
                    output.write(value)
                (path / name).chmod(0o600)
            body = json.dumps({"client": client, "token": token, "full": full})
            conn.request("POST", "/pair", body, {"Content-Type": "application/json"})
            reply = conn.getresponse()
            if reply.status != 200 or ssl.PEM_cert_to_DER_cert(json.loads(reply.read(8192))["cert"]) != der:
                raise ValueError("Pairing failed")
        finally:
            conn.close()
        for name in files:
            (path / name).replace(directory / name)
    return host


def remove_pair(directory: Path):
    for name in ("server.crt", "client.crt", "client.key", "full.key"):
        (directory / name).unlink(missing_ok=True)
    if directory.exists() and not any(directory.iterdir()):
        directory.rmdir()
