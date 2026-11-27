"""Keys, signatures, canonical encoding and commitments."""
import hashlib
import json
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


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
        return self._sk.sign(canon(obj)).hex()


def verify(pub: str, obj, sig: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(sig), canon(obj))
        return True
    except (InvalidSignature, ValueError):
        return False


def signed(keypair: Keypair, body: dict) -> dict:
    """Return body plus a 'sig' field over everything else."""
    return {**body, "sig": keypair.sign(body)}


def check_signed(pub: str, obj: dict) -> bool:
    body = {k: v for k, v in obj.items() if k != "sig"}
    return "sig" in obj and verify(pub, body, obj["sig"])
