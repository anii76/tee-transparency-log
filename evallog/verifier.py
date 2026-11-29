"""Verifier: checks a declared evaluation from public material only.

Input: the declaration, the vendor key, the log as read by log.read or rekor.read, published receipts.
Output: findings. 'error' and 'warning' are evidence; 'info' is worth noting but not evidence.
"""
from .crypto import canon, check_record, check_signed, commit, decl_hash, h
from .enclave import declaration_ok


def verify(declaration: dict, vendor_pub: str, entries: list, problems: list, receipts: list) -> list[dict]:
    findings = []

    def add(severity, code, detail=""):
        findings.append({"severity": severity, "code": code, "detail": detail})

    d, decl = declaration["body"], decl_hash(declaration)
    for p in problems:
        add(*p)
    if not declaration_ok(declaration):
        add("error", "declaration-unsigned")

    declared = {}
    for i, e in enumerate(entries):
        if e["type"] == "DECLARE" and e["decl"] == decl and check_record(e):
            declared.setdefault(e["inst"], i)
    missing = [name for name, pub in d["parties"].items() if pub not in declared]
    if missing:
        add("error", "declaration-not-logged", "by " + ", ".join(missing))
        return findings
    all_declared = max(declared[pub] for pub in d["parties"].values())

    instances, last, runs = {}, {}, 0
    for i, e in enumerate(entries):
        if e["decl"] != decl or e["type"] == "DECLARE":
            continue
        inst = e["inst"]
        if i < all_declared:
            add("error", "entry-before-declaration", e["type"])
        if not check_record(e):
            add("error", "bad-signature", f"entry {i}")
            continue
        if e["type"] == "BOOT":
            report = e["body"]["report"]
            if not (check_signed(vendor_pub, report) and report["instance_pub"] == inst and report["decl"] == decl):
                add("error", "bad-attestation", f"entry {i}")
            elif report["measurement"] != d["measurement"]:
                add("error", "wrong-measurement", f"entry {i}")
            instances[inst] = True
        elif inst not in instances:
            add("error", "unbooted-instance", f"entry {i}")
        if e["prev"] != last.get(inst):
            add("error", "chain-broken", f"entry {i}")
        last[inst] = h(canon(e))

        if e["type"] == "RUN":
            runs += 1
            if e["body"]["status"] != "success":
                add("warning", "failed-run", f"entry {i}")

    if runs > d["budget"]:
        add("error", "over-budget", f"{runs} > {d['budget']}")
    if len(instances) > d["max_instances"]:
        add("info", "extra-boots", f"{len(instances)} instances, declared max {d['max_instances']}")

    published, position = set(), {h(canon(e)): i for i, e in enumerate(entries)}
    for r in receipts:
        e, i = r["record"], position.get(h(canon(r["record"])))
        if i is None or e["type"] != "RUN":
            add("error", "receipt-not-in-log")
        elif e["decl"] != decl:
            add("error", "receipt-other-declaration")
        elif commit(r["payload"], r["salt"]) != e["body"]["commitment"]:
            add("error", "receipt-commitment-mismatch")
        else:
            published.add(i)

    if d["reporting"] == "all":
        for i, e in enumerate(entries):
            if (e["decl"] == decl and e["type"] == "RUN" and e["body"]["status"] == "success"
                    and i not in published):
                add("warning", "unpublished-run", f"entry {i}")
    return findings
