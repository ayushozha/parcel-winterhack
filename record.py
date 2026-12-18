"""Record both fictional scenarios from the running server for the public demo."""

import json
from pathlib import Path

import requests

from marketplace import EXAMPLE
from verify import verify_record

if __name__ == "__main__":
    for name in ("safe", "attack"):
        attack = name == "attack"
        response = requests.post(
            "http://127.0.0.1:8619/run",
            json={"text": EXAMPLE, "attack": attack, "marketplace": True},
            timeout=50,
        )
        response.raise_for_status()
        record = response.json()
        proof = verify_record(record)
        assert proof["blocked"] == attack
        assert len(proof["reviews"]) == 3
        assert all(r["verdict"] != "unavailable" for r in proof["reviews"])
        assert proof["reviews"][-1]["verdict"] == ("block" if attack else "pass")
        del record["restored"]
        Path(f"docs/{name}.json").write_text(json.dumps(record, indent=2))
