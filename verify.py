"""Verify published Parcel evidence locally without trusting a hosted backend."""

import json
from pathlib import Path

from app import digest, verify

GUARD = "agent1qt67f4m36g9tcslwph4pnry6tv78d070lq5haw8qj9pyrsw89w2fjtzhend"


def verify_record(record):
    receipt = json.loads(record["receipt"])
    assert verify(record["receipt"], GUARD), "Invalid signature"
    assert digest(record["masked"]).hex() == receipt["masked_hash"]
    assert digest(record["reply"]).hex() == receipt["reply_hash"]
    for field in ["trace", "reviews", "blocked"]:
        assert receipt[field] == record[field]
    return receipt


if __name__ == "__main__":
    for name in ("safe", "attack"):
        record = json.loads(Path(f"docs/{name}.json").read_text())
        proof = verify_record(record)
        print(name, "verified", proof["job"], "blocked", proof["blocked"])
