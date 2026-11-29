"""Declaration, simulated vendor and enclave, host hooks, toy task."""
import random

from . import log as local_log
from . import rekor
from .crypto import Keypair, canon, commit, decl_hash, h, new_salt, record_cert, sign_record, signed, verify

CHECK_LOGGED = {"local": local_log.check_logged, "rekor": rekor.check_logged}
ENCLAVE_RELEASE = h(b"evallog-enclave-v1")  # measurement of the honest enclave code


# ---------------------------------------------------------------- tasks

def eval_task(rng: random.Random) -> tuple[float, float]:
    """Toy evaluation: a noisy score. Its runtime leaks the score (low scores take longer)."""
    score = round(min(1.0, max(0.0, rng.gauss(0.6, 0.15))), 3)
    runtime = 100 - 50 * score
    return score, runtime


def eval_task_self_abort(rng: random.Random) -> tuple[float, float]:
    """Same evaluation, but the task crashes itself when its score looks bad."""
    score, runtime = eval_task(rng)
    if score < 0.6:
        raise RuntimeError("task aborted itself")
    return score, runtime


TASKS = {"eval-v1": eval_task, "eval-v1-abort": eval_task_self_abort}


def code_hash(name: str) -> str:
    return h(name.encode())


# ---------------------------------------------------------------- declaration

def make_declaration(lab: Keypair, evaluator: Keypair, log_desc: dict, **overrides) -> dict:
    body = {
        "parties": {"lab": lab.pub, "evaluator": evaluator.pub},
        "code_hashes": [code_hash("eval-v1")],
        "model_hash": h(b"model-weights"),
        "benchmark_hash": h(b"benchmark"),
        "budget": 5,
        "reporting": "all",  # every successful run must be published
        "log": log_desc,  # which log, and its pinned public key
        "measurement": ENCLAVE_RELEASE,
        "max_instances": 1,
    } | overrides
    return {"body": body, "sigs": {"lab": lab.sign(body), "evaluator": evaluator.sign(body)}}


def declare(log, parties: list[Keypair], declaration: dict) -> None:
    """Every party logs the declaration (already signed by all of them)."""
    for party in parties:
        record = sign_record(party, {"type": "DECLARE", "decl": decl_hash(declaration), "prev": None, "body": declaration})
        log.append(record, record_cert(party, record))


def declaration_ok(declaration: dict) -> bool:
    body, sigs = declaration["body"], declaration["sigs"]
    return all(verify(pub, body, sigs.get(p, "")) for p, pub in body["parties"].items())


# ---------------------------------------------------------------- vendor and host

class Vendor:
    """Stands in for the chip vendor: signs attestation reports (assumption A1)."""

    def __init__(self):
        self.key = Keypair()

    def attest(self, measurement: str, instance_pub: str, decl: str) -> dict:
        return signed(self.key, {"measurement": measurement, "instance_pub": instance_pub, "decl": decl})


class Killed(Exception):
    pass


class NotLogged(Exception):
    pass


class Host:
    """Runs the enclave. Supplies the log client and sees only timing (a side channel)."""

    def __init__(self, log):
        self.log = log

    def on_executed(self, elapsed: float | None) -> None:
        """Called after a run, before it is logged; an attacking host may raise Killed."""


# ---------------------------------------------------------------- enclave

class Enclave:
    def __init__(self, declaration: dict, host: Host, vendor: Vendor, rng: random.Random,
                 measurement: str = ENCLAVE_RELEASE):
        self.d, self.decl = declaration, decl_hash(declaration)
        self.host, self.rng = host, rng
        self.key = Keypair()  # per-boot key; never leaves the enclave
        self.report = vendor.attest(measurement, self.key.pub, self.decl)
        self.prev = None
        self.booted = False

    # -- logging: append, then check the proof against the log key pinned in the declaration
    def _log(self, type_: str, body: dict) -> dict:
        record = sign_record(self.key, {"type": type_, "decl": self.decl, "prev": self.prev, "body": body})
        cert = record_cert(self.key, record, self.report)
        proof = self.host.log.append(record, cert)
        if not self._is_logged(record, cert, proof):
            raise NotLogged(type_)
        self.prev = h(canon(record))
        return record

    def _is_logged(self, record: dict, cert: str | None, proof: dict) -> bool:
        desc = self.d["body"]["log"]
        return CHECK_LOGGED[desc["type"]](desc, record, cert, proof)

    def boot(self) -> None:
        if not declaration_ok(self.d):
            raise ValueError("declaration not signed by all parties")
        declared = {e["inst"] for i, e in enumerate(self.host.log.entries())
                    if e["type"] == "DECLARE" and e["decl"] == self.decl and self._is_logged(e, None, self.host.log.proof(i))}
        if not declared >= set(self.d["body"]["parties"].values()):
            raise ValueError("declaration not logged by every party")
        self._log("BOOT", {"report": self.report})
        self.booted = True

    def runs_used(self) -> int:
        return sum(e["type"] == "RUN" and e["decl"] == self.decl for e in self.host.log.entries())

    def run(self, task: str) -> dict | None:
        """Run a declared task, log the run, then release the result. None if refused."""
        assert self.booted, "nothing runs before BOOT is logged"
        used, d = self.runs_used(), self.d["body"]
        if code_hash(task) not in d["code_hashes"] or used >= d["budget"]:
            return None
        payload = {"run": used + 1, "task": task}
        try:
            score, runtime = TASKS[task](self.rng)
            payload |= {"status": "success", "score": score}
        except RuntimeError as err:  # a failed run is logged like any other
            runtime, payload = None, payload | {"status": "failure", "error": str(err)}
        self.host.on_executed(runtime)
        salt = new_salt()
        record = self._log("RUN", {"run": payload["run"], "status": payload["status"], "commitment": commit(payload, salt)})
        return {"payload": payload, "salt": salt, "record": record}
