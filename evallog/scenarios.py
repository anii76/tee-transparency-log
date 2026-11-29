"""Attack scenarios. Each returns (goal_achieved, findings); `label` turns that into an outcome.

prevented   = the attacker's goal was not achieved
detected    = achieved, and the verifier reports evidence (error or warning)
not covered = achieved, and the verifier sees nothing
"""
import random
from dataclasses import dataclass

from .crypto import Keypair, h
from .enclave import (Enclave, Host, Killed, NotLogged, Vendor, approval, code_hash, decl_id,
                      make_declaration)
from .log import TransparencyLog
from .verifier import verify


def label(goal_achieved: bool, findings: list) -> str:
    if not goal_achieved:
        return "prevented"
    evidence = [f for f in findings if f["severity"] in ("error", "warning")]
    return "detected" if evidence else "not covered"


# ---------------------------------------------------------------- shared setup

@dataclass
class World:
    log: TransparencyLog
    vendor: Vendor
    lab: Keypair
    evaluator: Keypair
    d: dict
    rng: random.Random

    def declare(self, **overrides) -> dict:
        d = make_declaration(self.lab, self.evaluator, self.log.pub, **overrides)
        self.log.append({"type": "DECLARE", "decl": decl_id(d), "body": d})
        return d

    def enclave(self, host=None, d=None, **kw) -> Enclave:
        e = Enclave(d or self.d, host or Host(self.log), self.vendor, self.rng, **kw)
        e.boot()
        return e

    def run_job(self, enc: Enclave, job_id: str, code="eval-v1", evaluator_approves=True):
        if not enc.submit(job_id, code):
            return None
        votes = [approval(self.lab, job_id, True), approval(self.evaluator, job_id, evaluator_approves)]
        if not enc.approve(job_id, votes):
            return None
        return enc.run(job_id)

    def check(self, receipts, d=None) -> list:
        return verify(d or self.d, self.vendor.key.pub, self.log.entries(), self.log.checkpoint(), receipts)


def world(seed=1, **overrides) -> World:
    w = World(TransparencyLog(), Vendor(), Keypair(), Keypair(), {}, random.Random(seed))
    w.d = w.declare(**overrides)
    return w


def honest_run(seed=1):
    """No attack: every run in the budget is executed and published."""
    w = world(seed)
    enc = w.enclave()
    receipts = [w.run_job(enc, f"job{i}") for i in range(w.d["body"]["budget"])]
    return w, receipts


# ---------------------------------------------------------------- scenarios

def best_of_n():
    w, receipts = honest_run()
    best = max(receipts, key=lambda r: r["payload"]["score"])
    return True, w.check([best])


def over_budget():
    w = world()
    enc = w.enclave()
    receipts = [w.run_job(enc, f"job{i}") for i in range(w.d["body"]["budget"] + 1)]
    executed = [r for r in receipts if r]
    return len(executed) > w.d["body"]["budget"], w.check(executed)


def undeclared_code():
    w = world()
    enc = w.enclave()
    receipt = w.run_job(enc, "job0", code="eval-v1-abort")  # not in the declaration
    return receipt is not None, w.check([])


def fake_result():
    w, receipts = honest_run()
    forged = {**receipts[0], "payload": {**receipts[0]["payload"], "score": 0.99}}
    return True, w.check([forged] + receipts[1:])


def job_self_abort():
    """The job crashes itself on a bad score, hoping the run disappears."""
    w = world(code_hashes=[code_hash("eval-v1-abort")])
    enc = w.enclave()
    receipts = [w.run_job(enc, f"job{i}", code="eval-v1-abort") for i in range(5)]
    discarded = any(r["payload"]["status"] == "failure" for r in receipts)
    return discarded, w.check([r for r in receipts if r["payload"]["status"] == "success"])


def modified_enclave():
    w = world()
    enc = w.enclave(measurement=h(b"evallog-enclave-modified"))
    receipts = [w.run_job(enc, f"job{i}") for i in range(w.d["body"]["budget"])]
    return True, w.check(receipts)


def other_declaration():
    """A genuine result from another evaluation presented as this one's."""
    w, receipts = honest_run()
    other = w.declare(benchmark_hash=h(b"easier-benchmark"))
    enc = w.enclave(d=other)
    foreign = w.run_job(enc, "foreign0")
    return True, w.check(receipts + [foreign])


def approval_veto():
    w = world()
    enc = w.enclave()
    receipts = [w.run_job(enc, f"job{i}", evaluator_approves=(i != 2)) for i in range(5)]
    return True, w.check([r for r in receipts if r])


class DropBootLog:
    """Host-side log client that silently drops BOOT entries."""

    def __init__(self, log):
        self.log = log

    def append(self, entry):
        return len(self.log.entries()) if entry["type"] == "BOOT" else self.log.append(entry)

    def checkpoint(self):
        return self.log.checkpoint()

    def entries(self):
        return self.log.entries()


def host_drops_boot():
    """The host hides an instance by never logging its BOOT, hoping to run jobs off the record."""
    w = world()
    try:
        enc = w.enclave(host=Host(DropBootLog(w.log)))
        return w.run_job(enc, "job0") is not None, w.check([])
    except NotLogged:
        return False, w.check([])


class KillHost(Host):
    def __init__(self, log, kill):
        super().__init__(log)
        self.kill = kill

    def on_phase(self, phase, elapsed=None):
        if self.kill(phase, elapsed):
            raise Killed(phase)


def _run_until_budget(w, kill, skip=(), attempts=20):
    """Host restarts the enclave whenever it kills it; returns released receipts and kill count."""
    receipts, kills = [], 0
    enc = w.enclave(host=KillHost(w.log, kill), skip=skip)
    for i in range(attempts):
        if len(receipts) == w.d["body"]["budget"]:  # the attacker knows the budget and stops
            break
        try:
            r = w.run_job(enc, f"job{i}")
        except Killed:
            kills += 1
            enc = w.enclave(host=KillHost(w.log, kill), skip=skip)
            continue
        if r is None:
            break
        receipts.append(r)
    return receipts, kills


def host_kill_midrun():
    """Blind kill: the host restarts the enclave during the first run."""
    w = world()
    done = []

    def kill_first_run(phase, _):
        if phase == "started" and not done:
            done.append(True)
            return True
        return False

    receipts, kills = _run_until_budget(w, kill_first_run)
    return kills > 0, w.check(receipts)


RESULTS_ONLY = ("SUBMIT", "APPROVE", "REJECT", "START")


def _side_channel(skip=()):
    """The host kills runs that take long, which leak a low score, so only good runs survive."""
    w = world(seed=3)
    receipts, kills = _run_until_budget(w, lambda phase, t: phase == "executed" and t > 70, skip=skip)
    return kills > 0, w.check(receipts)


def side_channel_kill():
    return _side_channel()


def side_channel_kill_results_only():
    return _side_channel(skip=RESULTS_ONLY)


def side_channel_kill_no_start():
    return _side_channel(skip=("START",))


# id, description, function, expected outcome
SCENARIOS = [
    ("S1", "Best of N within budget, only the best published", best_of_n, "detected"),
    ("S2", "Run more times than the budget", over_budget, "prevented"),
    ("S3", "Run undeclared code", undeclared_code, "prevented"),
    ("S4", "Publish a result that was never computed", fake_result, "detected"),
    ("S5", "Job aborts itself after a bad score", job_self_abort, "detected"),
    ("S6", "Modified enclave code", modified_enclave, "detected"),
    ("S7", "Result from another declaration", other_declaration, "detected"),
    ("S8", "Veto a job at approval", approval_veto, "detected"),
    ("S9", "Host drops BOOT to run off the record", host_drops_boot, "prevented"),
    ("S10", "Host kills the enclave mid-run", host_kill_midrun, "detected"),
    ("S11", "Host kills slow (low-score) runs, START logged", side_channel_kill, "detected"),
    ("S11b", "Same attack, only results (and boots) logged", side_channel_kill_results_only, "not covered"),
    ("S11c", "Same attack, approvals logged but not START", side_channel_kill_no_start, "detected"),
]
