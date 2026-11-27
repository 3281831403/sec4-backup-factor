"""Public tests for the backup factor primitives."""

import hashlib
import json

from engine.bkfactor import (
    check_format,
    code_batch,
    consume,
    generate,
    hash_codes,
)

POLICY = {
    "length": 10,
    "alphabet": "ABCDEFGHJKLMNPQRSTUVWXYZ23456789",
    "ttl_seconds": 86400,
    "min_remaining": 3,
    "require_audit": True,
}

NOW = 1763000000
SALT = "acct-salt-a"


def entries(codes, expires_at=NOW + 3600, used_at=None):
    records = hash_codes(list(codes), SALT)
    for record in records:
        record["issued_at"] = NOW - 60
        record["expires_at"] = expires_at
        record["used_at"] = used_at
    return records


def store_with(account, records):
    return {
        "primary": {account: {"factor": "password", "secret": "hashed-primary"}},
        "backup": {account: {"codes": records, "audit": []}},
    }


def test_generate_respects_policy():
    codes = generate(b"seed-material", 4, POLICY)
    assert isinstance(codes, list)
    assert len(codes) == 4
    assert len(set(codes)) == 4
    for code in codes:
        assert len(code) == POLICY["length"]
        assert set(code) <= set(POLICY["alphabet"])
        assert check_format(code, POLICY) is True
    assert generate(b"seed-material", 4, POLICY) == codes


def test_hash_codes_store_no_plaintext():
    code = "ABCDEFGHJK"
    records = hash_codes([code], SALT)
    assert len(records) == 1
    record = records[0]
    assert record["id"]
    assert record["salt"] == SALT
    assert code not in json.dumps(records)
    assert record["digest"] != hashlib.sha256(code.encode("utf-8")).hexdigest()
    other = hash_codes([code], "acct-salt-b")[0]
    assert other["digest"] != record["digest"]


def test_check_format_rejects_bad_shape():
    good = "ABCDEFGHJK"
    assert check_format(good, POLICY) is True
    assert check_format("ABC", POLICY) is False
    assert check_format("ABCDEFGHJKL", POLICY) is False
    assert check_format("ABCDEFGHI0", POLICY) is False
    assert check_format("", POLICY) is False


def test_consume_once_and_expired():
    code = "ABCDEFGHJK"
    store = store_with("alice", entries([code]))
    first = consume(store, "alice", code, NOW)
    assert first["ok"] is True
    assert first["reason"] == "ok"
    assert first["code_id"] == store["backup"]["alice"]["codes"][0]["id"]
    assert store["backup"]["alice"]["codes"][0]["used_at"] == NOW
    assert store["backup"]["alice"]["audit"], "every consumption must be logged"

    second = consume(store, "alice", code, NOW + 1)
    assert second["ok"] is False
    assert second["reason"] == "already_used"

    stale_code = "ABCDEFGHJL"
    stale_store = store_with("bob", entries([stale_code], expires_at=NOW - 1))
    stale = consume(stale_store, "bob", stale_code, NOW)
    assert stale["ok"] is False
    assert stale["reason"] == "expired"
    assert stale_store["backup"]["bob"]["codes"][0]["used_at"] is None


def test_batch_requests_independent():
    codes = ["ABCDEFGHJK", "ABCDEFGHJL"]
    store = store_with("carol", entries(codes))
    outcome = code_batch(
        [
            {"account": "carol", "code": codes[0]},
            {"account": "carol", "code": codes[1]},
        ],
        store,
        NOW,
    )
    results = outcome["results"]
    assert len(results) == 2
    assert outcome["ok_count"] == 2
    assert results[0]["ok"] is True
    assert results[1]["ok"] is True
    record_ids = [item["id"] for item in store["backup"]["carol"]["codes"]]
    assert [results[0]["code_id"], results[1]["code_id"]] == record_ids
    assert results[1]["remaining"] == 0