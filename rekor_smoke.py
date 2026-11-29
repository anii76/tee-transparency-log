"""Smoke test against Rekor v1: file records under a declaration hash, then find and check them.

    uv run python rekor_smoke.py            # staging (default)

Each record is a signed in-toto statement whose subject is the declaration hash, so Rekor indexes it
under that hash. Rekor keeps only fingerprints; the readable records travel in a small file.
"""
import base64
import hashlib
import json
import secrets
import sys
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from evallog.crypto import canon, commit, h, new_salt

BASE = sys.argv[1] if len(sys.argv) > 1 else "https://rekor.sigstage.dev"
PTYPE = "application/vnd.in-toto+json"


def call(path, data=None):
    req = urllib.request.Request(BASE + path, data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


class Key:
    def __init__(self):
        self.sk = Ed25519PrivateKey.generate()
        self.pem = self.sk.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)

    def envelope(self, payload: bytes) -> dict:
        pae = b"DSSEv1 %d %s %d %s" % (len(PTYPE), PTYPE.encode(), len(payload), payload)
        return {"payloadType": PTYPE, "payload": base64.b64encode(payload).decode(),
                "signatures": [{"sig": base64.b64encode(self.sk.sign(pae)).decode()}]}


def statement(decl: str, record: dict) -> bytes:
    return canon({"_type": "https://in-toto.io/Statement/v1",
                  "subject": [{"name": "declaration", "digest": {"sha256": decl}}],
                  "predicateType": "https://example.org/evallog/record/v0", "predicate": record})


def upload(key: Key, payload: bytes) -> tuple[str, dict]:
    spec = {"proposedContent": {"envelope": json.dumps(key.envelope(payload)),
                                "verifiers": [base64.b64encode(key.pem).decode()]}}
    return next(iter(call("/api/v1/log/entries", {"apiVersion": "0.0.1", "kind": "dsse", "spec": spec}).items()))


def search(query: dict, want: int) -> list:
    found = []
    for _ in range(6):  # the index may lag behind the log
        found = call("/api/v1/index/retrieve", query)
        if len(found) >= want:
            break
        time.sleep(5)
    return found


def root_from_proof(body: bytes, proof: dict) -> str:
    """RFC 6962 inclusion proof -> root."""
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


def check(decl: str, records: list[bytes], boot_pem: bytes) -> str:
    """The outsider: everything filed under `decl`, signed by the BOOT key, must match the file."""
    logged = {}
    for uuid in search({"hash": "sha256:" + decl}, 8):
        entry = next(iter(call(f"/api/v1/log/entries/{uuid}").values()))
        raw = base64.b64decode(entry["body"])
        spec = json.loads(raw)["spec"]
        if base64.b64decode(spec["signatures"][0]["verifier"]).strip() != boot_pem.strip():
            continue  # filed under our hash by somebody else
        proof = entry["verification"]["inclusionProof"]
        assert root_from_proof(raw, proof) == proof["rootHash"], "inclusion proof fails"
        logged[spec["payloadHash"]["value"]] = entry["integratedTime"]
    files = {hashlib.sha256(r).hexdigest() for r in records}
    if files - set(logged):
        return f"FAIL: {len(files - set(logged))} record(s) in the file are not in the log"
    if set(logged) - files:
        return f"FAIL: {len(set(logged) - files)} logged record(s) missing from the file"
    return f"OK: {len(logged)} records, all in the log"


if __name__ == "__main__":
    enclave, stranger = Key(), Key()
    decl = h(secrets.token_bytes(32))
    records, prev = [], None
    for i in range(7):
        kind = ("DECLARE", "BOOT")[i] if i < 2 else "RUN"
        rec = {"type": kind, "prev": prev}
        if kind == "RUN":
            rec |= {"n": i - 1, "commitment": commit({"score": 0.5}, new_salt())}
        records.append(statement(decl, rec))
        prev = h(records[-1])
    t0 = time.time()
    entries = [upload(enclave, r) for r in records]
    print(f"{BASE}: uploaded {len(entries)} records in {time.time() - t0:.1f}s, log indexes", [e["logIndex"] for _, e in entries])
    upload(stranger, statement(decl, {"type": "RUN", "n": 99, "note": "not from the enclave"}))
    print("declaration", decl)
    print("search by declaration:", len(search({"hash": "sha256:" + decl}, 8)), "entries (7 ours + 1 stranger expected)")
    keyq = {"hash": "sha256:" + hashlib.sha256(enclave.pem).hexdigest()}  # the index key for a raw public key
    print("search by enclave key:", len(search(keyq, 7)), "entries (7 expected)")
    print("honest file       ->", check(decl, records, enclave.pem))
    print("run 3 left out    ->", check(decl, records[:4] + records[5:], enclave.pem))
    print("run 3 altered     ->", check(decl, records[:4] + [records[4].replace(b'"n":3', b'"n":9')] + records[5:], enclave.pem))
