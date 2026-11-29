import copy

import pytest

from evallog import crypto, outsider, rekor, scenarios as sc
from evallog.crypto import Keypair, decl_hash, record_cert, sign_record
from tests.fake_rekor import FakeRekor


def new_log():
    call = FakeRekor()
    return rekor.RekorLog(call, call("/api/v1/log/publicKey"))


@pytest.fixture(autouse=True)
def on_rekor(monkeypatch):
    monkeypatch.setattr(sc, "new_log", new_log)
    monkeypatch.setattr(rekor.time, "sleep", lambda s: None)


def codes(findings, *severities):
    return {f["code"] for f in findings if f["severity"] in (severities or ("error", "warning"))}


def test_honest_run_has_no_findings():
    w, receipts = sc.honest_run()
    assert w.check(receipts) == []


@pytest.mark.parametrize("sid, title, scenario, expected", sc.SCENARIOS, ids=[s[0] for s in sc.SCENARIOS])
def test_scenarios_have_the_same_outcome_on_rekor(sid, title, scenario, expected):
    goal, findings = scenario()
    assert sc.label(goal, findings) == expected, findings


def test_outsider_needs_only_the_hash_and_the_receipts():
    w, receipts = sc.honest_run()
    published = outsider.publish(w, receipts)
    d, records, findings = outsider.check(published, w.log.call, w.log.pub)
    assert d == w.d and findings == [] and sum(r["type"] == "RUN" for r in records) == 5
    assert "DECLARE 5 runs, publish all" in outsider.listing(published["declaration"], w.log.call, w.log.pub)


def test_unknown_declaration():
    w, receipts = sc.honest_run()
    d, _, findings = outsider.check({**outsider.publish(w, receipts), "declaration": "0" * 64}, w.log.call, w.log.pub)
    assert d is None and codes(findings) == {"declaration-not-in-log"}


def spam_plain(w, spam, record):
    return record_cert(spam, record)


def spam_forged_attestation(w, spam, record):
    fake_vendor = sc.Vendor()
    return record_cert(spam, record, fake_vendor.attest(w.d["body"]["measurement"], spam.pub, decl_hash(w.d)))


def spam_other_code(w, spam, record):  # genuine chip, but not the declared software
    return record_cert(spam, record, w.vendor.attest("00" * 32, spam.pub, decl_hash(w.d)))


def spam_other_declaration(w, spam, record):  # genuine enclave of some other evaluation
    return record_cert(spam, record, w.vendor.attest(w.d["body"]["measurement"], spam.pub, "00" * 32))


def spam_stolen_attestation(w, spam, record):  # the real enclave's report on the spammer's own key
    real = next(s for s in w.log.sent if s["record"]["type"] == "BOOT")["record"]["body"]["report"]
    return record_cert(spam, record, real)


@pytest.mark.parametrize("make_cert", [spam_plain, spam_forged_attestation, spam_other_code, spam_other_declaration,
                                       spam_stolen_attestation])
def test_strangers_are_noted_but_are_not_evidence(make_cert):
    w, receipts = sc.honest_run()
    spam = Keypair()
    record = sign_record(spam, {"type": "RUN", "decl": decl_hash(w.d), "prev": None, "body": {"run": 6, "status": "success"}})
    w.log.append(record, make_cert(w, spam, record))
    findings = w.check(receipts)
    assert codes(findings) == set() and codes(findings, "info") == {"unrelated-entries"}


def opened_and_logged(w, record, cert):
    return rekor.open_entry(w.log.append(record, cert))


def test_certificate_that_shows_another_record_than_was_signed():
    w = sc.world()
    key = Keypair()
    body = {"type": "RUN", "decl": decl_hash(w.d), "prev": None, "body": {"status": "success"}}
    signed, shown = sign_record(key, body), sign_record(key, {**body, "body": {"status": "failure"}})
    assert opened_and_logged(w, signed, record_cert(key, signed))
    assert opened_and_logged(w, signed, record_cert(key, shown)) is None


def test_record_of_another_signer_is_not_opened():
    w, _ = sc.honest_run()
    spam, run = Keypair(), w.log.sent[-1]["record"]
    resigned = {**run, "sig": spam.sign_raw(crypto._pae(crypto.statement(run)))}
    assert opened_and_logged(w, resigned, record_cert(spam, run)) is None


def test_record_with_a_corrupted_signature_is_not_opened():
    w = sc.world()
    key = Keypair()
    record = sign_record(key, {"type": "RUN", "decl": decl_hash(w.d), "prev": None, "body": {}})
    assert opened_and_logged(w, record, record_cert(key, {**record, "sig": "00" * 64})) is None


def test_a_run_cannot_be_buried_under_an_earlier_copy_without_attestation():
    """A host sees each record before logging it, and could log a copy first without the attestation."""
    w = sc.world()
    enc, real = w.enclave(), w.log.append

    def copy_first(record, cert):
        real(record, record_cert(enc.key, record))
        w.log.sent.pop()  # the copy is in Rekor, not in what the host shows the enclave
        return real(record, cert)

    w.log.append = copy_first
    receipts = [enc.run("eval-v1") for _ in range(5)]
    _, records, _ = outsider.check(outsider.publish(w, receipts), w.log.call, w.log.pub)
    assert sum(r["type"] == "RUN" for r in records) == 5
    assert "unpublished-run" in codes(w.check(receipts[:-1]))


def test_replayed_record_counts_once():
    w, receipts = sc.honest_run()
    last = w.log.sent[-1]["record"]
    _, pem = rekor._stored(w.log.sent[-1]["proof"])
    w.log.append(last, pem + "\n\n")
    assert w.check(receipts) == []


def test_index_losing_a_record_is_noticed():
    w, receipts = sc.honest_run()
    w.log.call.lost.add(5)
    assert "chain-broken" in codes(w.check(receipts))


def test_declaration_must_be_logged_by_both_parties():
    w = sc.world()
    w.log.sent.pop()  # the evaluator's entry is withheld from the enclave
    with pytest.raises(ValueError, match="every party"):
        w.enclave()


def test_declaration_logged_by_one_party_only():
    w = sc.world()
    d = sc.make_declaration(w.lab, w.evaluator, w.log.desc, budget=1)
    sc.declare(w.log, [w.lab], d)
    assert codes(w.check([], d)) == {"declaration-not-logged"}


def test_stranger_cannot_pass_off_another_declaration():
    w = sc.world()
    d = sc.make_declaration(w.lab, w.evaluator, w.log.desc, budget=1)
    spam, fake = Keypair(), sc.make_declaration(w.lab, w.evaluator, w.log.desc, budget=99)
    record = sign_record(spam, {"type": "DECLARE", "decl": decl_hash(d), "prev": None, "body": fake})
    w.log.append(record, record_cert(spam, record))  # filed first, under d's hash
    sc.declare(w.log, [w.lab, w.evaluator], d)
    read, _, _ = rekor.read(decl_hash(d), w.vendor.key.pub, w.log.pub, w.log.call)
    assert read == d


def test_declaration_naming_another_log_is_reported():
    w = sc.world()
    other = {**w.log.desc, "pub": FakeRekor()("/api/v1/log/publicKey")}
    d = sc.make_declaration(w.lab, w.evaluator, other)
    sc.declare(w.log, [w.lab, w.evaluator], d)
    assert "declaration-names-another-log" in codes(w.check([], d))


def test_log_key_must_be_the_one_the_outsider_trusts():
    w, receipts = sc.honest_run()
    other = FakeRekor()("/api/v1/log/publicKey")
    _, _, findings = outsider.check(outsider.publish(w, receipts), w.log.call, other)
    assert "bad-log-entry" in codes(findings)


@pytest.mark.parametrize("field", ["signedEntryTimestamp", "checkpoint", "hashes", "integratedTime", "key", "record"])
def test_forged_log_evidence_is_rejected(field):
    w, _ = sc.honest_run()
    desc, r = copy.deepcopy(w.d["body"]["log"]), copy.deepcopy(w.log.sent[4])
    assert rekor.check_logged(desc, r["record"], None, r["proof"])
    ver, proof = r["proof"]["verification"], r["proof"]["verification"]["inclusionProof"]
    if field == "signedEntryTimestamp":
        ver[field] = w.log.sent[5]["proof"]["verification"][field]
    elif field == "checkpoint":
        proof[field] = w.log.sent[5]["proof"]["verification"]["inclusionProof"][field]
    elif field == "hashes":
        proof[field] = ["00" * 32] * len(proof[field])
    elif field == "integratedTime":
        r["proof"][field] += 1
    elif field == "record":
        r["record"] = w.log.sent[5]["record"]
    else:
        desc["pub"] = FakeRekor()("/api/v1/log/publicKey")
    assert not rekor.check_logged(desc, r["record"], None, r["proof"])


def test_enclave_refuses_to_run_without_a_valid_proof():
    w = sc.world()
    real = w.log.append
    w.log.append = lambda record, cert: {**real(record, cert), "integratedTime": 0}
    with pytest.raises(sc.NotLogged):
        w.enclave()
