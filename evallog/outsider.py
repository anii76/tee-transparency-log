"""What the public runs, from a declaration hash and the published receipts. Everything else comes from Rekor.

    uv run python -m evallog.outsider <declaration hash>       # what is in the log
    uv run python -m evallog.outsider receipts.json            # and: does the published result hold?
"""
import datetime
import json
import pathlib
import sys

from . import rekor
from .crypto import decl_hash, verify as verify_sig
from .verifier import verify


def publish(world, receipts) -> dict:
    """What a party publishes. The vendor key stands in for the chip maker's public root."""
    return {"declaration": decl_hash(world.d), "vendor_pub": world.vendor.key.pub, "receipts": receipts}


def check(published: dict, call, log_pub: str) -> tuple[dict | None, list, list]:
    d, records, problems = rekor.read(published["declaration"], published["vendor_pub"], log_pub, call)
    if d is None:
        return None, [], [{"severity": s, "code": c, "detail": x} for s, c, x in problems]
    return d, records, verify(d, published["vendor_pub"], records, problems, published["receipts"])


def listing(decl: str, call, log_pub: str) -> str:
    lines, names = [], {}
    for e in rekor.fetch(decl, call):
        record, report = rekor.open_entry(e) or (None, None)
        when = datetime.datetime.fromtimestamp(e["integratedTime"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        what, who = "(not a record)", ""
        if record:
            what, who = f"{record['type']} {record['body'].get('run', '')}".strip(), f"key {record['inst'][:8]}"
            if record["type"] == "DECLARE":
                names = {pub: n for n, pub in record["body"]["body"]["parties"].items()}
                body = record["body"]["body"]
                signed = verify_sig(record["inst"], body, record["body"]["sigs"].get(names.get(record["inst"]), ""))
                what += f" {body['budget']} runs, publish {body['reporting']}"
                who += f" ({names.get(record['inst'], 'unknown')}, signed: {signed})"
            else:  # the attestation itself is checked in `check`, against the chip maker's key
                who += f" (attestation attached, code {report['measurement'][:8]})" if report else " (no attestation)"
            if record["type"] == "RUN":
                what += f" sealed {record['body'].get('commitment', '')[:12]}"
        ok = "ok " if rekor.check_entry(log_pub, e) else "BAD"
        lines.append(f"  {e['logIndex']}  {when}  proof {ok} {what:32} {who}")
    return "\n".join([f"In Rekor under {decl}:"] + lines)


def report(published: dict, d: dict | None, records: list, findings: list) -> str:
    lines = []
    if d:
        runs = sum(r["type"] == "RUN" for r in records)
        lines = [f"declared: {d['body']['budget']} runs, publish {d['body']['reporting']} | in the log: {runs} runs | "
                 f"published: {[r['payload'].get('score') for r in published['receipts']]}"]
    lines += [f"  {f['severity']:7} {f['code']} {f['detail']}" for f in findings]
    bad = any(f["severity"] in ("error", "warning") for f in findings)
    return "\n".join(lines + ["VERDICT: " + ("problems found" if bad else "this is what the declared evaluation found")])


if __name__ == "__main__":
    call, arg = rekor.Http(rekor.STAGING), sys.argv[1]
    published = json.loads(pathlib.Path(arg).read_text()) if arg.endswith(".json") else None
    print(listing(published["declaration"] if published else arg, call, rekor.STAGING_KEY))
    if published:
        print(report(published, *check(published, call, rekor.STAGING_KEY)))
