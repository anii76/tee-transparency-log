"""Declaration, simulated vendor and enclave, host hooks, toy workload."""
import random

from .crypto import Keypair, canon, check_signed, commit, h, new_salt, signed, verify
from .log import check_checkpoint

ENCLAVE_RELEASE = h(b"evallog-enclave-v1")  # measurement of the honest enclave code


# ---------------------------------------------------------------- workload

def eval_job(rng: random.Random) -> tuple[float, float]:
    """Toy evaluation: a noisy score. Its runtime leaks the score (low scores take longer)."""
    score = round(min(1.0, max(0.0, rng.gauss(0.6, 0.15))), 3)
    runtime = 100 - 50 * score
    return score, runtime


def eval_job_self_abort(rng: random.Random) -> tuple[float, float]:
    """Same evaluation, but the job crashes itself when its score looks bad."""
    score, runtime = eval_job(rng)
    if score < 0.6:
        raise RuntimeError("job aborted itself")
    return score, runtime


CODE = {"eval-v1": eval_job, "eval-v1-abort": eval_job_self_abort}


def code_hash(name: str) -> str:
    return h(name.encode())


# ---------------------------------------------------------------- declaration

def make_declaration(lab: Keypair, evaluator: Keypair, log_pub: str, **overrides) -> dict:
    body = {
        "parties": {"lab": lab.pub, "evaluator": evaluator.pub},
        "code_hashes": [code_hash("eval-v1")],
        "model_hash": h(b"model-weights"),
        "benchmark_hash": h(b"benchmark"),
        "budget": 5,
        "reporting": "all",  # every successful run must be published
        "log_pub": log_pub,
        "measurement": ENCLAVE_RELEASE,
        "max_instances": 1,
    } | overrides
    return {"body": body, "sigs": {"lab": lab.sign(body), "evaluator": evaluator.sign(body)}}


def decl_id(declaration: dict) -> str:
    return h(canon(declaration["body"]))


def declaration_ok(declaration: dict) -> bool:
    body, sigs = declaration["body"], declaration["sigs"]
    return all(verify(pub, body, sigs.get(p, "")) for p, pub in body["parties"].items())


def approval(party: Keypair, job_id: str, approve: bool) -> dict:
    return signed(party, {"job": job_id, "approve": approve})


# ---------------------------------------------------------------- vendor and host

class Vendor:
    """Stands in for the chip vendor: signs attestation reports (assumption A1)."""

    def __init__(self):
        self.key = Keypair()

    def attest(self, measurement: str, instance_pub: str) -> dict:
        return signed(self.key, {"measurement": measurement, "instance_pub": instance_pub})


class Killed(Exception):
    pass


class NotLogged(Exception):
    pass


class Host:
    """Runs the enclave. Supplies the log client and sees only timing (a side channel)."""

    def __init__(self, log):
        self.log = log

    def on_phase(self, phase: str, elapsed: float | None = None) -> None:
        """Called between enclave steps; an attacking host may raise Killed."""


# ---------------------------------------------------------------- enclave

class Enclave:
    def __init__(self, declaration: dict, host: Host, vendor: Vendor, rng: random.Random,
                 measurement: str = ENCLAVE_RELEASE, skip: tuple = ()):
        self.d, self.decl = declaration, decl_id(declaration)
        self.host, self.rng = host, rng
        self.skip = skip  # entry types NOT logged; only used to compare weaker designs
        self.key = Keypair()  # per-boot key; never leaves the enclave
        self.report = vendor.attest(measurement, self.key.pub)
        self.prev = None
        self.jobs: dict[str, dict] = {}
        self.booted = False

    # -- logging: append, then check the entry is really in a valid checkpoint
    def _log(self, type_: str, body: dict) -> tuple[dict, int, dict] | None:
        if type_ in self.skip:
            return None
        entry = signed(self.key, {"type": type_, "decl": self.decl, "inst": self.key.pub,
                                  "prev": self.prev, "body": body})
        index = self.host.log.append(entry)
        checkpoint, entries = self.host.log.checkpoint(), self.host.log.entries()
        if not (check_checkpoint(self.d["body"]["log_pub"], checkpoint, entries)
                and index < checkpoint["size"] and entries[index] == entry):
            raise NotLogged(type_)
        self.prev = h(canon(entry))
        return entry, index, checkpoint

    def boot(self) -> None:
        if not declaration_ok(self.d):
            raise ValueError("declaration not signed by all parties")
        entries = self.host.log.entries()
        if not any(e["type"] == "DECLARE" and e["decl"] == self.decl for e in entries):
            raise ValueError("declaration not logged")
        self.host.on_phase("boot")
        self._log("BOOT", {"report": self.report})
        self.booted = True

    def submit(self, job_id: str, code_name: str) -> bool:
        assert self.booted, "no jobs before BOOT is logged"
        ok = code_hash(code_name) in self.d["body"]["code_hashes"] and code_name in CODE
        self._log("SUBMIT", {"job": job_id, "code_hash": code_hash(code_name)})
        if not ok:
            self._log("REJECT", {"job": job_id, "reason": "undeclared code"})
            return False
        self.jobs[job_id] = {"code": code_name, "approved": False}
        return True

    def approve(self, job_id: str, approvals: list[dict]) -> bool:
        parties = self.d["body"]["parties"]
        votes = {p: a["approve"] for a in approvals for p, pub in parties.items()
                 if a["job"] == job_id and check_signed(pub, a)}
        if set(votes) == set(parties) and all(votes.values()):
            self._log("APPROVE", {"job": job_id})
            self.jobs[job_id]["approved"] = True
            return True
        self._log("REJECT", {"job": job_id, "reason": "not approved"})
        return False

    def _runs_used(self) -> int:
        counted = "END" if "START" in self.skip else "START"
        return sum(e["type"] == counted and e["decl"] == self.decl for e in self.host.log.entries())

    def run(self, job_id: str) -> dict | None:
        """Run an approved job; return the receipt, or None if refused."""
        job = self.jobs.get(job_id)
        if not job or not job["approved"]:
            return None
        if self._runs_used() >= self.d["body"]["budget"]:
            self._log("REJECT", {"job": job_id, "reason": "budget exhausted"})
            return None
        self._log("START", {"job": job_id})
        self.host.on_phase("started")
        try:
            score, runtime = CODE[job["code"]](self.rng)
            payload = {"job": job_id, "status": "success", "score": score}
        except Exception as err:  # the job failed; the enclave still records it
            runtime, payload = None, {"job": job_id, "status": "failure", "error": str(err)}
        self.host.on_phase("executed", elapsed=runtime)  # timing is all the host sees
        salt = new_salt()
        entry, index, checkpoint = self._log("END", {"job": job_id, "status": payload["status"],
                                                     "commitment": commit(payload, salt)})
        return {"payload": payload, "salt": salt, "index": index, "entry": entry, "checkpoint": checkpoint}
