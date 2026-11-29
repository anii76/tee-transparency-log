"""Offline stand-in for Rekor v1: same replies, same proofs, same signatures."""
import base64
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from evallog.crypto import canon
from evallog.log import node_hash


def _mth(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return node_hash(_mth(leaves[:k]), _mth(leaves[k:]))


def _path(m, leaves):
    if len(leaves) == 1:
        return []
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return _path(m, leaves[:k]) + [_mth(leaves[k:])] if m < k else _path(m - k, leaves[k:]) + [_mth(leaves[:k])]


class FakeRekor:
    url = "fake"

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.bodies, self.index, self.lost = [], {}, set()

    def _pub(self, fmt):
        return self.key.public_key().public_bytes(fmt, serialization.PublicFormat.SubjectPublicKeyInfo)

    def _sign(self, data):
        return self.key.sign(data, ec.ECDSA(hashes.SHA256()))

    def _entry(self, i):
        leaves = [hashlib.sha256(b"\x00" + b).digest() for b in self.bodies]
        root = _mth(leaves)
        text = f"fake - 1\n{len(leaves)}\n{base64.b64encode(root).decode()}\n"
        e = {"body": base64.b64encode(self.bodies[i]).decode(), "integratedTime": 1700000000 + i, "logIndex": i,
             "logID": hashlib.sha256(self._pub(serialization.Encoding.DER)).hexdigest()}
        sig = base64.b64encode(b"\0\0\0\0" + self._sign(text.encode())).decode()
        return {**e, "verification": {
            "signedEntryTimestamp": base64.b64encode(self._sign(canon(e))).decode(),
            "inclusionProof": {"logIndex": i, "treeSize": len(leaves), "rootHash": root.hex(),
                               "hashes": [x.hex() for x in _path(i, leaves)], "checkpoint": f"{text}\n— fake {sig}\n"}}}

    def __call__(self, path, data=None):
        if path == "/api/v1/log/publicKey":
            return self._pub(serialization.Encoding.PEM).decode()
        if path == "/api/v1/index/retrieve":
            return [str(i) for i in self.index.get(data["hash"], []) if i not in self.lost]
        if path.startswith("/api/v1/log/entries/"):
            return {path.rsplit("/", 1)[1]: self._entry(int(path.rsplit("/", 1)[1]))}
        content = data["spec"]["proposedContent"]
        env, verifier = json.loads(content["envelope"]), base64.b64decode(content["verifiers"][0])
        payload, sig = base64.b64decode(env["payload"]), base64.b64decode(env["signatures"][0]["sig"])
        pub = (x509.load_pem_x509_certificate(verifier).public_key() if b"CERTIFICATE" in verifier
               else serialization.load_pem_public_key(verifier))
        pub.verify(sig, b"DSSEv1 %d %s %d %s" % (len(env["payloadType"]), env["payloadType"].encode(), len(payload), payload))
        self.bodies.append(canon({"kind": "dsse", "spec": {
            "payloadHash": {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()},
            "signatures": [{"signature": base64.b64encode(sig).decode(), "verifier": base64.b64encode(verifier).decode()}]}}))
        i = len(self.bodies) - 1
        for s in json.loads(payload)["subject"]:
            self.index.setdefault("sha256:" + s["digest"]["sha256"], []).append(i)
        return {str(i): self._entry(i)}
