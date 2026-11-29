"""Append-only local log with RFC 6962 Merkle roots and signed checkpoints.

A log client offers: desc, append(record, cert) -> proof, proof(index), entries().
"""
import hashlib

from .crypto import Keypair, canon, check_signed, signed


def leaf_hash(entry: dict) -> bytes:
    return hashlib.sha256(b"\x00" + canon(entry)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(entries: list) -> str:
    """RFC 6962 Merkle tree hash over the entries."""
    def mth(leaves):
        if len(leaves) == 1:
            return leaves[0]
        k = 1 << ((len(leaves) - 1).bit_length() - 1)  # largest power of 2 < n
        return node_hash(mth(leaves[:k]), mth(leaves[k:]))

    if not entries:
        return hashlib.sha256(b"").hexdigest()
    return mth([leaf_hash(e) for e in entries]).hex()


def check_checkpoint(log_pub: str, checkpoint: dict, entries: list) -> bool:
    """A checkpoint is valid if the log signed it and it matches the first `size` entries."""
    return (
        check_signed(log_pub, checkpoint)
        and checkpoint["size"] <= len(entries)
        and merkle_root(entries[: checkpoint["size"]]) == checkpoint["root"]
    )


def check_logged(desc: dict, record: dict, cert: str | None, proof: dict) -> bool:
    """Enclave side: is this record really in the log? (local log: recompute the whole tree)"""
    checkpoint, entries = proof["checkpoint"], proof["entries"]
    return (check_checkpoint(desc["pub"], checkpoint, entries) and proof["index"] < checkpoint["size"]
            and entries[proof["index"]] == record)


def read(declaration: dict, log) -> tuple[list, list]:
    """Outsider side: (records, problems)."""
    checkpoint, entries = log.checkpoint(), log.entries()
    if not check_checkpoint(declaration["body"]["log"]["pub"], checkpoint, entries):
        return [], [("error", "bad-checkpoint", "")]
    return entries[: checkpoint["size"]], []


class TransparencyLog:
    """Honest local log."""

    def __init__(self):
        self.key = Keypair()
        self._entries: list[dict] = []

    @property
    def desc(self) -> dict:
        return {"type": "local", "pub": self.key.pub}

    def append(self, record: dict, cert: str) -> dict:
        self._entries.append(record)
        return self.proof(len(self._entries) - 1)

    def proof(self, index: int) -> dict:
        return {"index": index, "checkpoint": self.checkpoint(), "entries": self.entries()}

    def checkpoint(self) -> dict:
        return signed(self.key, {"size": len(self._entries), "root": merkle_root(self._entries)})

    def entries(self) -> list[dict]:
        return list(self._entries)
