import json
from pathlib import Path

import pytest

from verify import verify_record


@pytest.mark.parametrize("name", ["safe", "attack"])
def test_signed_receipts(name):
    record = json.loads(Path(f"docs/{name}.json").read_text())
    assert verify_record(record)["blocked"] == (name == "attack")
    record["reply"] += " altered"
    with pytest.raises(AssertionError):
        verify_record(record)
