"""Accepted-findings file.

Entries hold a salted, deliberately slow hash instead of the secret, so a
committed baseline does not hand out a cheap way to guess weak passwords.
"""
import hashlib
import json
import os
from collections import Counter

ROUNDS = 100_000


def _digest(salt, f):
    return hashlib.pbkdf2_hmac("sha256", f.identity.encode("utf-8", "surrogatepass"), salt, ROUNDS).hex()


def write(path, findings):
    salt = os.urandom(16)
    entries = [{"rule": f.rule, "path": f.path, "hash": _digest(salt, f)} for f in findings]
    # "x" refuses to overwrite a file or write through a planted link.
    with open(path, "x", encoding="utf-8") as out:
        json.dump({"version": 1, "salt": salt.hex(), "accepted": entries}, out, indent=2)
        out.write("\n")


def apply(path, result):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    try:
        if data["version"] != 1:
            raise ValueError("unsupported baseline version")
        salt = bytes.fromhex(data["salt"])
        accepted = Counter((e["rule"], e["path"], e["hash"]) for e in data["accepted"])
    except (KeyError, TypeError, AttributeError):
        raise ValueError("not a hardscan baseline")
    places = {(rule, where) for rule, where, _ in accepted}
    kept = []
    for f in result.findings:
        key = (f.rule, f.path, _digest(salt, f)) if (f.rule, f.path) in places else None
        if key and accepted[key] > 0:
            accepted[key] -= 1  # a second copy of an accepted finding is still new
            result.suppressed_baseline += 1
        else:
            kept.append(f)
    result.findings = kept
