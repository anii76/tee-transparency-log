"""A real evaluation logged on Rekor staging, then checked as an outsider would, honest and cheating.

    uv run python demo_rekor.py       # about 20 entries on rekor.sigstage.dev; receipts in receipts/
"""
import copy
import json
import pathlib
import time

from evallog import rekor, scenarios as sc
from evallog.crypto import Keypair, decl_hash, record_cert, sign_record
from evallog.outsider import check, listing, publish, report

OUT = pathlib.Path("receipts")


def show(name, published):
    (OUT / f"{name}.json").write_text(json.dumps(published, indent=1))
    print(f"\n=== {name}")
    print(report(published, *check(published, call, rekor.STAGING_KEY)))


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    call = rekor.Http(rekor.STAGING)
    sc.new_log = lambda: rekor.RekorLog(call)

    t = time.time()
    w = sc.world(seed=1)
    enc = w.enclave()
    receipts = [enc.run("eval-v1") for _ in range(5)]
    print(f"5 runs, {len(w.log.sent)} records logged in {time.time() - t:.0f}s")
    spam = Keypair()  # a stranger files a fake run under the same declaration
    fake = sign_record(spam, {"type": "RUN", "decl": decl_hash(w.d), "prev": None, "body": {"run": 6, "status": "success", "commitment": "00" * 32}})
    w.log.append(fake, record_cert(spam, fake))
    print(listing(decl_hash(w.d), call, rekor.STAGING_KEY))

    honest = publish(w, receipts)
    show("honest", honest)
    show("best_of_n", {**honest, "receipts": [max(receipts, key=lambda r: r["payload"]["score"])]})
    show("worst_left_out", {**honest, "receipts": sorted(receipts, key=lambda r: r["payload"]["score"])[1:]})
    edited = copy.deepcopy(honest)
    edited["receipts"][0]["payload"]["score"] = 0.99
    show("score_edited", edited)

    show("second_enclave", publish(*sc.second_enclave()))
