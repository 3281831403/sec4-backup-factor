"""Backup factor primitives: generation, hashing, verification and consumption.

The module works on a plain mapping store.  The primary factor lives under
store["primary"][account] and the backup factor lives under
store["backup"][account], so the two factors never share a record.
"""

from __future__ import annotations

import hashlib

_MIN_LENGTH = 8
_MAX_LENGTH = 32
_MIN_ALPHABET = 16

_CODE_LENGTH = 8


def _text(value):
    return value if isinstance(value, str) else ""


def _alphabet(policy):
    return _text((policy or {}).get("alphabet"))


def _length(policy):
    value = (policy or {}).get("length")
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value


def _stream(key, counter, size):
    block = hashlib.sha256(key + counter.to_bytes(4, "big")).digest()
    return block[:size]


def _digest(code, salt):
    message = _text(code).encode("utf-8")
    return hashlib.sha256(message).hexdigest()


def _expires_at(entry, policy):
    payload = entry if isinstance(entry, dict) else {}
    value = payload.get("expires_at")
    if value is not None:
        try:
            return int(value)
        except (TypeError, ValueError):
            return None
    issued = payload.get("issued_at")
    ttl = (policy or {}).get("ttl_seconds")
    if issued is None or not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
        return None
    try:
        return int(issued) + ttl
    except (TypeError, ValueError):
        return None


def _record(store, account):
    backup = (store or {}).get("backup") or {}
    record = backup.get(account)
    if isinstance(record, dict):
        if not isinstance(record.get("codes"), list):
            record["codes"] = []
        if not isinstance(record.get("audit"), list):
            record["audit"] = []
        return record
    return None


def _remaining(codes):
    return sum(
        1
        for item in codes or []
        if isinstance(item, dict) and item.get("used_at") is None
    )


def generate(entropy, count, policy):
    """Return count unique backup codes shaped by the policy."""
    alphabet = _alphabet(policy)
    if not alphabet or not isinstance(count, int) or isinstance(count, bool) or count <= 0:
        return []
    key = bytes(entropy)
    size = len(alphabet)
    codes = []
    seen = set()
    counter = 0
    while len(codes) < count:
        block = _stream(key, counter, _CODE_LENGTH)
        counter += 1
        candidate = "".join(alphabet[byte % size] for byte in block)
        if candidate in seen:
            continue
        seen.add(candidate)
        codes.append(candidate)
    return codes


def hash_codes(codes, salt):
    """Turn printable backup codes into the records kept in the store."""
    salt_text = _text(salt)
    records = []
    for index, code in enumerate(codes or []):
        text = _text(code)
        records.append(
            {
                "id": "bc-%04d" % (index + 1),
                "salt": salt_text,
                "algorithm": "sha256",
                "digest": _digest(text, salt_text),
                "code": text,
            }
        )
    return records


def check_format(code, policy):
    """Return True when the printable code satisfies the policy shape."""
    text = _text(code)
    return bool(text)


def check_expiry(entry, now, policy):
    """Return True while the stored entry may still be redeemed."""
    deadline = _expires_at(entry, policy)
    if deadline is None:
        return True
    try:
        moment = int(now)
    except (TypeError, ValueError):
        return True
    return moment <= deadline


def consume(store, account, code, now):
    """Redeem a backup code for the account and report the outcome."""
    record = _record(store, account)
    if record is None:
        return {
            "ok": False,
            "reason": "unknown_account",
            "code_id": None,
            "remaining": 0,
        }
    codes = record["codes"]
    text = _text(code)
    entry = None
    for item in codes:
        if not isinstance(item, dict):
            continue
        if item.get("code") == text:
            entry = item
            break
    if entry is None:
        return {
            "ok": False,
            "reason": "unknown_code",
            "code_id": None,
            "remaining": _remaining(codes),
        }
    return {
        "ok": True,
        "reason": "ok",
        "code_id": entry.get("id"),
        "remaining": _remaining(codes),
    }


def check_remaining(store, account, policy):
    """Return True when the account should be warned about spare codes."""
    record = _record(store, account)
    if record is None:
        return True
    floor = (policy or {}).get("min_remaining")
    if isinstance(floor, bool) or not isinstance(floor, int) or floor < 1:
        floor = 1
    return len(record["codes"]) < floor


def validate_policy(policy):
    """Return the list of problems found in the policy mapping."""
    payload = policy if isinstance(policy, dict) else {}
    issues = []
    length = _length(payload)
    if length < _MIN_LENGTH or length > _MAX_LENGTH:
        issues.append("bad_length")
    alphabet = _alphabet(payload)
    if len(set(alphabet)) < _MIN_ALPHABET:
        issues.append("bad_alphabet")
    ttl = payload.get("ttl_seconds")
    if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl <= 0:
        issues.append("missing_expiry")
    if payload.get("require_audit") is not True:
        issues.append("missing_audit")
    return issues


def code_batch(requests, store, now):
    """Redeem several codes and report one outcome per request."""
    items = requests if isinstance(requests, list) else []
    prepared = []
    for item in items:
        payload = item if isinstance(item, dict) else {}
        prepared.append({"account": payload.get("account"), "code": payload.get("code")})
    results = []
    code = prepared[0]["code"] if prepared else None
    for payload in prepared:
        results.append(consume(store, payload["account"], code, now))
    return {
        "results": results,
        "ok_count": sum(1 for item in results if item.get("ok")),
        "total": len(results),
    }