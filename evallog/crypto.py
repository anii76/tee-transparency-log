"""Keys, signatures, canonical encoding, commitments and log records."""
import datetime
import hashlib
import json
import secrets

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID


def canon(obj) -> bytes:
    """Deterministic encoding of anything we sign or hash."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_salt() -> str:
    return secrets.token_hex(16)


def commit(payload: dict, salt: str) -> str:
    """C = H(payload || salt): public, binding, hides the payload."""
    return h(canon({"payload": payload, "salt": salt}))


class Keypair:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self.pub = self._sk.public_key().public_bytes_raw().hex()

    def sign(self, obj) -> str:
        return self.sign_raw(canon(obj))

    def sign_raw(self, data: bytes) -> str:
        return self._sk.sign(data).hex()


def verify(pub: str, obj, sig: str) -> bool:
    return verify_raw(pub, canon(obj), sig)


def verify_raw(pub: str, data: bytes, sig: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(sig), data)
        return True
    except (InvalidSignature, ValueError):
        return False


def signed(keypair: Keypair, body: dict) -> dict:
    """Return body plus a 'sig' field over everything else."""
    return {**body, "sig": keypair.sign(body)}


def check_signed(pub: str, obj: dict) -> bool:
    body = {k: v for k, v in obj.items() if k != "sig"}
    return "sig" in obj and verify(pub, body, obj["sig"])


# ---------------------------------------------------------------- log records
# A record is an in-toto statement about its declaration, signed as a DSSE envelope. The subject is the
# declaration hash, which is what makes records findable in a public log.

PAYLOAD_TYPE = "application/vnd.in-toto+json"
ATTESTATION_OID = x509.ObjectIdentifier("1.3.6.1.4.1.32473.1")  # IANA example number, prototype only
RECORD_OID = x509.ObjectIdentifier("1.3.6.1.4.1.32473.2")


def statement(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k != "sig"}
    return canon({"_type": "https://in-toto.io/Statement/v1",
                  "subject": [{"name": "declaration", "digest": {"sha256": body["decl"]}}],
                  "predicateType": "https://example.org/evallog/record/v0", "predicate": body})


def _pae(payload: bytes) -> bytes:
    return b"DSSEv1 %d %s %d %s" % (len(PAYLOAD_TYPE), PAYLOAD_TYPE.encode(), len(payload), payload)


def sign_record(key: Keypair, body: dict) -> dict:
    record = {**body, "inst": key.pub}
    return {**record, "sig": key.sign_raw(_pae(statement(record)))}


def check_record(record: dict) -> bool:
    return verify_raw(record["inst"], _pae(statement(record)), record.get("sig", ""))


def record_cert(key: Keypair, record: dict, report: dict | None = None) -> str:
    """Self-signed certificate for the signer, carrying the record and, for an enclave, its attestation.

    Logs that keep only fingerprints (Rekor) still keep the certificate, so the record stays readable.
    """
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "evallog-record")])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key._sk.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(hours=1))
               .not_valid_after(now + datetime.timedelta(days=1))
               .add_extension(x509.UnrecognizedExtension(RECORD_OID, canon(record)), critical=False))
    if report:
        builder = builder.add_extension(x509.UnrecognizedExtension(ATTESTATION_OID, canon(report)), critical=False)
    return builder.sign(key._sk, None).public_bytes(serialization.Encoding.PEM).decode()


def read_cert(pem: str) -> tuple[str, dict, dict | None] | None:
    """(signer's public key, record, attestation report or None), or None if this is not one of our certificates."""
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
        ext = {e.oid: e.value.value for e in cert.extensions if e.oid in (RECORD_OID, ATTESTATION_OID)}
        report = json.loads(ext[ATTESTATION_OID]) if ATTESTATION_OID in ext else None
        return cert.public_key().public_bytes_raw().hex(), json.loads(ext[RECORD_OID]), report
    except (ValueError, AttributeError, KeyError):
        return None


def decl_hash(declaration: dict) -> str:
    return h(canon(declaration["body"]))
