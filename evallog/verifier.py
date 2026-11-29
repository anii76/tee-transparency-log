"""Verifier: checks a declared evaluation from public material only.

Input: the declaration, the vendor key, all log entries, the latest checkpoint, published receipts.
Output: findings. 'error' and 'warning' are evidence; 'info' is worth noting but not evidence.
"""
from .crypto import canon, check_signed, commit, h
from .enclave import decl_id, declaration_ok
from .log import check_checkpoint


def verify(declaration: dict, vendor_pub: str, entries: list, checkpoint: dict, receipts: list) -> list[dict]:
    findings = []

    def add(severity, code, detail=""):
        findings.append({"severity": severity, "code": code, "detail": detail})

    d, decl = declaration["body"], decl_id(declaration)
    if not check_checkpoint(d["log_pub"], checkpoint, entries):
        add("error", "bad-checkpoint")
        return findings
    entries = entries[: checkpoint["size"]]
    if not declaration_ok(declaration):
        add("error", "declaration-unsigned")

    declared = [i for i, e in enumerate(entries) if e["type"] == "DECLARE" and e["decl"] == decl]
    if not declared:
        add("error", "declaration-not-logged")
        return findings

    instances, last, open_runs, approved = {}, {}, {}, {}
    starts = 0
    for i, e in enumerate(entries):
        if e["decl"] != decl or e["type"] == "DECLARE":
            continue
        inst = e["inst"]
        if i < declared[0]:
            add("error", "entry-before-declaration", e["type"])
        if not check_signed(inst, e):
            add("error", "bad-signature", f"entry {i}")
            continue
        if e["type"] == "BOOT":
            report = e["body"]["report"]
            if not (check_signed(vendor_pub, report) and report["instance_pub"] == inst):
                add("error", "bad-attestation", f"entry {i}")
            elif report["measurement"] != d["measurement"]:
                add("error", "wrong-measurement", f"entry {i}")
            instances[inst] = True
        elif inst not in instances:
            add("error", "unbooted-instance", f"entry {i}")
        if e["prev"] != last.get(inst):
            add("error", "chain-broken", f"entry {i}")
        last[inst] = h(canon(e))

        job = (inst, e["body"].get("job"))
        if e["type"] == "APPROVE":
            approved[job] = i
        elif e["type"] == "START":
            starts += 1
            open_runs[job] = i
            approved.pop(job, None)
        elif e["type"] == "END":
            open_runs.pop(job, None)
            approved.pop(job, None)
            if e["body"]["status"] != "success":
                add("warning", "failed-run", f"entry {i}")
        elif e["type"] == "REJECT":
            approved.pop(job, None)
            add("warning", "rejected-job", e["body"]["reason"])

    for job, i in open_runs.items():
        add("warning", "aborted-run", f"START at entry {i} has no END")
    for job, i in approved.items():
        add("warning", "approved-no-result", f"APPROVE at entry {i}: never ran, or ran and left no trace")
    if starts > d["budget"]:
        add("error", "over-budget", f"{starts} > {d['budget']}")
    if len(instances) > d["max_instances"]:
        add("info", "extra-boots", f"{len(instances)} instances, declared max {d['max_instances']}")

    published = set()
    for r in receipts:
        e = entries[r["index"]] if r["index"] < len(entries) else None
        if e is None or e != r["entry"] or e["type"] != "END":
            add("error", "receipt-not-in-log")
        elif e["decl"] != decl:
            add("error", "receipt-other-declaration")
        elif commit(r["payload"], r["salt"]) != e["body"]["commitment"]:
            add("error", "receipt-commitment-mismatch")
        else:
            published.add(r["index"])

    if d["reporting"] == "all":
        for i, e in enumerate(entries):
            if (e["decl"] == decl and e["type"] == "END" and e["body"]["status"] == "success"
                    and i not in published):
                add("warning", "unpublished-run", f"entry {i}")
    return findings
