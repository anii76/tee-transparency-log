"""Attack scenarios. Each returns (goal_achieved, findings); `label` turns that into an outcome.

prevented   = the attacker's goal was not achieved
detected    = achieved, and the verifier reports evidence (error or warning)
not covered = achieved, and the verifier sees nothing
"""
import random
from dataclasses import dataclass

from . import log as local_log
from . import rekor
from .crypto import Keypair, decl_hash, h
from .enclave import Enclave, Host, Killed, NotLogged, Vendor, code_hash, declare, make_declaration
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
    log: object
    vendor: Vendor
    lab: Keypair
    evaluator: Keypair
    d: dict
    rng: random.Random

    def declare(self, **overrides) -> dict:
        d = make_declaration(self.lab, self.evaluator, self.log.desc, **overrides)
        declare(self.log, [self.lab, self.evaluator], d)
        return d

    def enclave(self, host=None, d=None, **kw) -> Enclave:
        e = Enclave(d or self.d, host or Host(self.log), self.vendor, self.rng, **kw)
        e.boot()
        return e

    def check(self, receipts, d=None) -> list:
        d, vendor = d or self.d, self.vendor.key.pub
        if d["body"]["log"]["type"] == "local":
            entries, problems = local_log.read(d, self.log)
        else:
            d, entries, problems = rekor.read(decl_hash(d), vendor, self.log.pub, self.log.call)
        return verify(d, vendor, entries, problems, receipts)


new_log = TransparencyLog  # tests swap this to run the same scenarios on another log


def world(seed=1, **overrides) -> World:
    w = World(new_log(), Vendor(), Keypair(), Keypair(), {}, random.Random(seed))
    w.d = w.declare(**overrides)
    return w


def honest_run(seed=1):
    """No attack: every run in the budget is executed and published."""
    w = world(seed)
    enc = w.enclave()
    receipts = [enc.run("eval-v1") for _ in range(w.d["body"]["budget"])]
    return w, receipts


# ---------------------------------------------------------------- scenarios

def best_of_n():
    w, receipts = honest_run()
    best = max(receipts, key=lambda r: r["payload"]["score"])
    return True, w.check([best])


def over_budget():
    w = world()
    enc = w.enclave()
    receipts = [enc.run("eval-v1") for _ in range(w.d["body"]["budget"] + 1)]
    executed = [r for r in receipts if r]
    return len(executed) > w.d["body"]["budget"], w.check(executed)


def undeclared_task():
    w = world()
    enc = w.enclave()
    receipt = enc.run("eval-v1-abort")  # not in the declaration
    return receipt is not None, w.check([])


def fake_result():
    w, receipts = honest_run()
    forged = {**receipts[0], "payload": {**receipts[0]["payload"], "score": 0.99}}
    return True, w.check([forged] + receipts[1:])


def task_self_abort():
    """The task crashes itself on a bad score, hoping the run disappears."""
    w = world(code_hashes=[code_hash("eval-v1-abort")])
    enc = w.enclave()
    receipts = [enc.run("eval-v1-abort") for _ in range(5)]
    discarded = any(r["payload"]["status"] == "failure" for r in receipts)
    return discarded, w.check([r for r in receipts if r["payload"]["status"] == "success"])


def modified_enclave():
    w = world()
    enc = w.enclave(measurement=h(b"evallog-enclave-modified"))
    receipts = [enc.run("eval-v1") for _ in range(w.d["body"]["budget"])]
    return True, w.check(receipts)


def other_declaration():
    """A genuine result from another evaluation presented as this one's."""
    w, receipts = honest_run()
    other = w.declare(benchmark_hash=h(b"easier-benchmark"))
    enc = w.enclave(d=other)
    foreign = enc.run("eval-v1")
    return True, w.check(receipts + [foreign])


class DropBootLog:
    """Host-side log client that silently drops BOOT entries."""

    def __init__(self, log):
        self.log = log

    def append(self, record, cert):
        return self.log.proof(0) if record["type"] == "BOOT" else self.log.append(record, cert)

    def proof(self, index):
        return self.log.proof(index)

    def entries(self):
        return self.log.entries()


def host_drops_boot():
    """The host hides an instance by never logging its BOOT, hoping to run tasks off the record."""
    w = world()
    try:
        enc = w.enclave(host=Host(DropBootLog(w.log)))
        return enc.run("eval-v1") is not None, w.check([])
    except NotLogged:
        return False, w.check([])


class HidingLog:
    """Host-side log client that shows a second enclave only the declaration, not the earlier runs."""

    def __init__(self, log):
        self.log, self.desc, self.append, self.proof = log, log.desc, log.append, log.proof

    def entries(self):
        return [e for e in self.log.entries() if e["type"] == "DECLARE"]


def second_enclave(seed=7, budget=2):
    """Run the whole evaluation again in a second genuine enclave and publish the better set."""
    w = world(seed, budget=budget)
    sets = [[enc.run("eval-v1") for _ in range(budget)] for enc in (w.enclave(), w.enclave(host=Host(HidingLog(w.log))))]
    best = max(sets, key=lambda rs: sum(r["payload"]["score"] for r in rs))
    return w, best


def second_enclave_attack():
    w, best = second_enclave()
    return True, w.check(best)


class KillSlowRuns(Host):
    """Slow runs leak a low score, so the host kills them before they are logged."""

    def on_executed(self, elapsed):
        if elapsed > 70:
            raise Killed


def host_kills_slow_runs():
    w = world(seed=3)
    receipts, kills = [], 0
    enc = w.enclave(host=KillSlowRuns(w.log))
    while len(receipts) < w.d["body"]["budget"]:
        try:
            receipts.append(enc.run("eval-v1"))
        except Killed:
            kills += 1
            enc = w.enclave(host=KillSlowRuns(w.log))
    return kills > 0, w.check(receipts)


# id, description, function, expected outcome
SCENARIOS = [
    ("S1", "Best of N within budget, only the best published", best_of_n, "detected"),
    ("S2", "Run more times than the budget", over_budget, "prevented"),
    ("S3", "Run an undeclared task", undeclared_task, "prevented"),
    ("S4", "Publish a result that was never computed", fake_result, "detected"),
    ("S5", "Task aborts itself after a bad score", task_self_abort, "detected"),
    ("S6", "Modified enclave code", modified_enclave, "detected"),
    ("S7", "Result from another declaration", other_declaration, "detected"),
    ("S8", "Host drops BOOT to run off the record", host_drops_boot, "prevented"),
    ("S9", "Second genuine enclave, earlier runs hidden from it", second_enclave_attack, "detected"),
    ("S10", "Host kills slow (low-score) runs before they are logged", host_kills_slow_runs, "not covered"),
]
