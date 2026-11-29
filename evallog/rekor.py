"""Rekor v1 as the public log.

Rekor keeps fingerprints of what is signed, and the signer's certificate in full. Each record travels in
that certificate, so the log alone gives back the declaration and every record filed under its hash.
"""
import base64
import hashlib
import json
import time
import urllib.error
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .crypto import PAYLOAD_TYPE, canon, check_record, check_signed, decl_hash, read_cert, statement

STAGING = "https://rekor.sigstage.dev"
STAGING_KEY = """-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDODRU688UYGuy54mNUlaEBiQdTE9
nYLr0lg6RXowI/QV/RE1azBn4Eg5/2uTOMbhB1/gfcHzijzFi9Tk+g1Prg==
-----END PUBLIC KEY-----
"""


class Http:
    def __init__(self, url: str = STAGING):
        self.url = url

    def __call__(self, path: str, data=None):
        req = urllib.request.Request(self.url + path, data=json.dumps(data).encode() if data is not None else None,
                                     headers={"Content-Type": "application/json", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                return json.loads(raw) if "json" in r.headers.get("Content-Type", "") else raw.decode()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Rekor {e.code}: {e.read().decode()[:500]}") from e


class RekorLog:
    """Host-side client."""

    def __init__(self, call, pub: str = STAGING_KEY):
        self.call, self.pub = call, pub
        self.sent: list[dict] = []  # what this host logged: {record, proof}

    @property
    def desc(self) -> dict:
        return {"type": "rekor", "url": self.call.url, "pub": self.pub}

    def append(self, record: dict, cert: str) -> dict:
        envelope = {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(statement(record)).decode(),
                    "signatures": [{"sig": base64.b64encode(bytes.fromhex(record["sig"])).decode()}]}
        spec = {"proposedContent": {"envelope": json.dumps(envelope),
                                    "verifiers": [base64.b64encode(cert.encode()).decode()]}}
        reply = self.call("/api/v1/log/entries", {"apiVersion": "0.0.1", "kind": "dsse", "spec": spec})
        proof = next(iter(reply.values()))
        self.sent.append({"record": record, "proof": proof})
        return proof

    def proof(self, index: int) -> dict:
        return self.sent[index]["proof"]

    def entries(self) -> list[dict]:
        return [s["record"] for s in self.sent]


# ---------------------------------------------------------------- checks

def _root(body: bytes, proof: dict) -> str:
    """RFC 6962 inclusion proof -> tree root."""
    node = hashlib.sha256(b"\x00" + body).digest()
    fn, sn = proof["logIndex"], proof["treeSize"] - 1
    for p in map(bytes.fromhex, proof["hashes"]):
        if fn % 2 or fn == sn:
            node = hashlib.sha256(b"\x01" + p + node).digest()
            while fn % 2 == 0 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            node = hashlib.sha256(b"\x01" + node + p).digest()
        fn, sn = fn >> 1, sn >> 1
    return node.hex()


def check_entry(log_pem: str, entry: dict) -> bool:
    """Rekor really logged this entry: timestamp signature, signed checkpoint and inclusion proof."""
    try:
        key = serialization.load_pem_public_key(log_pem.encode())
        der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if entry["logID"] != hashlib.sha256(der).hexdigest():
            return False
        ver = entry["verification"]
        promise = canon({k: entry[k] for k in ("body", "integratedTime", "logID", "logIndex")})
        key.verify(base64.b64decode(ver["signedEntryTimestamp"]), promise, ec.ECDSA(hashes.SHA256()))
        proof = ver["inclusionProof"]
        text, sigs = proof["checkpoint"].split("\n\n", 1)
        sig = base64.b64decode(sigs.strip().splitlines()[0].split(" ")[-1])[4:]  # drop the 4-byte key id
        key.verify(sig, (text + "\n").encode(), ec.ECDSA(hashes.SHA256()))
        _, size, root = text.split("\n")[:3]
        return (int(size) == proof["treeSize"] and base64.b64decode(root).hex() == proof["rootHash"]
                and _root(base64.b64decode(entry["body"]), proof) == proof["rootHash"])
    except (InvalidSignature, ValueError, KeyError, IndexError):
        return False


def _stored(entry: dict) -> tuple[str, str]:
    """(record hash, certificate or key) as stored by Rekor."""
    spec = json.loads(base64.b64decode(entry["body"]))["spec"]
    return spec["payloadHash"]["value"], base64.b64decode(spec["signatures"][0]["verifier"]).decode().strip()


def open_entry(entry: dict) -> tuple[dict, dict | None] | None:
    """(record, attestation report) if this entry carries a record its signer really signed, else None."""
    payload, pem = _stored(entry)
    found = read_cert(pem)
    if not found:
        return None
    key, record, report = found
    try:
        genuine = (record["inst"] == key and check_record(record)
                   and hashlib.sha256(statement(record)).hexdigest() == payload)
    except (KeyError, TypeError, AttributeError):
        return None
    return (record, report) if genuine else None


def check_logged(desc: dict, record: dict, cert: str | None, proof: dict) -> bool:
    """Enclave side: the proof must be Rekor's, about exactly this record (and stored with this certificate)."""
    if not (proof and check_entry(desc["pub"], proof)):
        return False
    payload, pem = _stored(proof)
    return (hashlib.sha256(statement(record)).hexdigest() == payload and (cert is None or pem == cert.strip())
            and (open_entry(proof) or [None])[0] == record)


def fetch(decl: str, call, retries: int = 1) -> list:
    """Everything Rekor's search returns for a declaration hash, in log order."""
    found = {}
    for attempt in range(retries):  # the search index can lag behind the log
        if attempt:
            time.sleep(3)
        for uuid in call("/api/v1/index/retrieve", {"hash": "sha256:" + decl}):
            if uuid not in found:
                found[uuid] = next(iter(call(f"/api/v1/log/entries/{uuid}").values()))
    return sorted(found.values(), key=lambda e: e["logIndex"])


def read(decl: str, vendor_pub: str, log_pub: str, call) -> tuple[dict | None, list, list]:
    """Outsider side, from the declaration hash alone: (declaration, records in log order, problems)."""
    problems, opened, unrelated = [], [], 0
    for entry in fetch(decl, call, retries=2):
        if not check_entry(log_pub, entry):
            problems.append(("error", "bad-log-entry", str(entry.get("logIndex"))))
        elif found := open_entry(entry):
            opened.append(found)
        else:
            unrelated += 1

    declaration = next((r["body"] for r, _ in opened if r["type"] == "DECLARE" and decl_hash(r["body"]) == decl), None)
    if declaration is None:
        return None, [], problems + [("error", "declaration-not-in-log", "")]
    d, records = declaration["body"], []
    if d["log"].get("pub") != log_pub:
        problems.append(("error", "declaration-names-another-log", ""))
    for record, report in opened:
        party = record["inst"] in d["parties"].values()
        enclave = (report and check_signed(vendor_pub, report) and report["instance_pub"] == record["inst"]
                   and report["decl"] == decl and report["measurement"] == d["measurement"])
        if not (party or enclave):
            unrelated += 1
        elif record not in records:  # the same record logged twice counts once
            records.append(record)
    if unrelated:
        problems.append(("info", "unrelated-entries", str(unrelated)))
    return declaration, records, problems
