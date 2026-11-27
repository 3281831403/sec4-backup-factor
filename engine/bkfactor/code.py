"""Backup factor primitives: generation, hashing, verification and consumption.

The module works on a plain mapping store.  The primary factor lives under
store["primary"][account] and the backup factor lives under
store["backup"][account], so the two factors never share a record.

Security properties enforced here:

* printable codes are never persisted -- only a salted digest is kept;
* every code is single-use, and every attempt is appended to the audit log;
* a code is never accepted once its validity window has closed;
* the remaining count only considers codes that have not been used yet;
* the warning check compares unused codes against the policy floor;
* policy validation reports every missing or malformed requirement;
* batch redemption treats each request as an independent consumption.
"""

from __future__ import annotations

import hashlib
import hmac

_MIN_LENGTH = 8
_MAX_LENGTH = 32
_MIN_ALPHABET = 16

_DEFAULT_ALGORITHM = "sha256"

# Audit outcomes defined by the storage contract.
_OUTCOME_CONSUMED = "consumed"
_OUTCOME_ALREADY_USED = "rejected:already_used"
_OUTCOME_EXPIRED = "rejected:expired"
_OUTCOME_UNKNOWN = "rejected:unknown_code"


def _text(value):
    return value if isinstance(value, str) else ""


def _alphabet(policy):
    return _text((policy or {}).get("alphabet"))


def _length(policy):
    value = (policy or {}).get("length")
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value


def _ttl(policy):
    value = (policy or {}).get("ttl_seconds")
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _floor(policy):
    value = (policy or {}).get("min_remaining")
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def _int_or_none(value):
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _stream(key, counter, size):
    block = hashlib.sha256(key + counter.to_bytes(4, "big")).digest()
    return block[:size]


def _digest(code, salt, algorithm=_DEFAULT_ALGORITHM):
    """Salted, algorithm-aware digest of a printable code.

    The salt is the HMAC key, so the same code under two different salts
    produces two unrelated digests and a bare unsalted hash never matches.
    """
    try:
        return hmac.new(
            _text(salt).encode("utf-8"),
            _text(code).encode("utf-8"),
            algorithm,
        ).hexdigest()
    except (TypeError, ValueError):
        return None


def _expires_at(entry, policy):
    """Return the deadline, or None when it cannot be established."""
    payload = entry if isinstance(entry, dict) else {}
    raw = payload.get("expires_at")
    if raw is not None:
        return _int_or_none(raw)
    issued = _int_or_none(payload.get("issued_at"))
    ttl = _ttl(policy)
    if issued is None or ttl is None:
        return None
    return issued + ttl


def _record(store, account):
    """Return the backup record for the account, or None when absent."""
    try:
        backup = (store or {}).get("backup") or {}
        record = backup.get(account)
    except (AttributeError, TypeError):
        return None
    return record if isinstance(record, dict) else None


def _codes(record):
    codes = record.get("codes") if isinstance(record, dict) else None
    return codes if isinstance(codes, list) else []


def _audit(record, create=False):
    audit = record.get("audit") if isinstance(record, dict) else None
    if isinstance(audit, list):
        return audit
    if create:
        audit = []
        record["audit"] = audit
        return audit
    return []


def _log(record, at, account, code_id, outcome):
    _audit(record, create=True).append(
        {
            "at": at,
            "account": account,
            "code_id": code_id,
            "outcome": outcome,
        }
    )


def _remaining(codes):
    return sum(
        1
        for item in codes or []
        if isinstance(item, dict) and item.get("used_at") is None
    )


def _response(ok, reason, code_id, remaining):
    return {
        "ok": ok,
        "reason": reason,
        "code_id": code_id,
        "remaining": remaining,
    }


def _matches(entry, code):
    digest = entry.get("digest") if isinstance(entry, dict) else None
    if not isinstance(digest, str) or not digest:
        return False
    algorithm = _text(entry.get("algorithm")) or _DEFAULT_ALGORITHM
    computed = _digest(code, entry.get("salt"), algorithm)
    if computed is None:
        return False
    return hmac.compare_digest(computed, digest)


def generate(entropy, count, policy):
    """Return count unique backup codes shaped by the policy."""
    alphabet = _alphabet(policy)
    size = len(alphabet)
    length = _length(policy)
    if not alphabet or length < 1 or length > _MAX_LENGTH:
        return []
    if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
        return []
    try:
        key = bytes(entropy)
    except TypeError:
        return []
    # Refuse impossible requests instead of spinning forever.
    if size ** length < count:
        return []

    codes = []
    seen = set()
    counter = 0
    attempts = 0
    limit = max(count * 256, 4096)
    while len(codes) < count and attempts < limit:
        attempts += 1
        if counter >= 1 << 32:
            break
        block = _stream(key, counter, length)
        counter += 1
        candidate = "".join(alphabet[byte % size] for byte in block)
        if candidate in seen:
            continue
        seen.add(candidate)
        codes.append(candidate)
    return codes


def hash_codes(codes, salt):
    """Turn printable backup codes into the records kept in the store.

    The printable text never reaches storage: only a per-record salted digest
    is kept, so a snapshot of the store cannot reveal usable codes.
    """
    salt_text = _text(salt)
    records = []
    for index, code in enumerate(codes or []):
        text = _text(code)
        records.append(
            {
                "id": "bc-%04d" % (index + 1),
                "salt": salt_text,
                "algorithm": _DEFAULT_ALGORITHM,
                "digest": _digest(text, salt_text, _DEFAULT_ALGORITHM),
                "issued_at": None,
                "expires_at": None,
                "used_at": None,
            }
        )
    return records


def check_format(code, policy):
    """Return True when the printable code satisfies the policy shape."""
    text = code if isinstance(code, str) else ""
    if not text:
        return False
    length = _length(policy)
    if length < 1 or len(text) != length:
        return False
    alphabet = _alphabet(policy)
    if not alphabet:
        return False
    allowed = set(alphabet)
    return all(character in allowed for character in text)


def check_expiry(entry, now, policy):
    """Return True while the stored entry may still be redeemed."""
    deadline = _expires_at(entry, policy)
    moment = _int_or_none(now)
    if deadline is None or moment is None:
        # An entry whose expiry cannot be derived is never considered valid.
        return False
    # Reaching expires_at exactly counts as expired.
    return moment < deadline


def consume(store, account, code, now, policy=None):
    """Redeem a backup code for the account and report the outcome."""
    record = _record(store, account)
    if record is None:
        return _response(False, "unknown_account", None, 0)

    codes = _codes(record)
    text = _text(code)
    moment = _int_or_none(now)
    audit_at = moment if moment is not None else now

    if not text:
        _log(record, audit_at, account, None, _OUTCOME_UNKNOWN)
        return _response(False, "unknown_code", None, _remaining(codes))

    matched = [
        item for item in codes if isinstance(item, dict) and _matches(item, text)
    ]
    if not matched:
        _log(record, audit_at, account, None, _OUTCOME_UNKNOWN)
        return _response(False, "unknown_code", None, _remaining(codes))

    # A record that was already burned poisons the whole code, even if a
    # duplicate record for the same printable text still looks unused.
    if any(item.get("used_at") is not None for item in matched):
        first_id = matched[0].get("id")
        _log(record, audit_at, account, first_id, _OUTCOME_ALREADY_USED)
        return _response(
            False, "already_used", None, _remaining(codes)
        )

    if moment is None or any(
        not check_expiry(item, moment, policy) for item in matched
    ):
        first_id = matched[0].get("id")
        _log(record, audit_at, account, first_id, _OUTCOME_EXPIRED)
        return _response(False, "expired", None, _remaining(codes))

    # Burn every record that carries this printable value so the code can
    # never be redeemed twice through a duplicated entry.
    for item in matched:
        item["used_at"] = moment
    first_id = matched[0].get("id")
    _log(record, moment, account, first_id, _OUTCOME_CONSUMED)
    return _response(True, "ok", first_id, _remaining(codes))


def check_remaining(store, account, policy):
    """Return True when the account should be warned about spare codes."""
    record = _record(store, account)
    if record is None:
        return True
    floor = _floor(policy)
    if floor is None:
        floor = 1
    return _remaining(_codes(record)) < floor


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
    if _ttl(payload) is None:
        issues.append("missing_expiry")
    if _floor(payload) is None:
        issues.append("missing_min_remaining")
    if payload.get("require_audit") is not True:
        issues.append("missing_audit")
    return issues


def code_batch(requests, store, now, policy=None):
    """Redeem several codes and report one outcome per request."""
    items = requests if isinstance(requests, list) else []
    results = []
    for item in items:
        payload = item if isinstance(item, dict) else {}
        results.append(
            consume(
                store,
                payload.get("account"),
                payload.get("code"),
                now,
                policy,
            )
        )
    return {
        "results": results,
        "ok_count": sum(1 for item in results if item.get("ok")),
        "total": len(results),
    }
