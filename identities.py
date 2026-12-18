import asyncio
import os
import secrets
from pathlib import Path

from uagents import Agent

ROLES = {
    "Mask": "Replace contact and order details in English support tickets with reusable placeholders. Use synthetic examples only.",
    "Dispatch": "Draft a support response from a masked ticket about duplicate charges, late shipments or cancellations. Never executes refunds.",
    "Guard": "Check a proposed support reply for exposed contact information and unsafe instructions before delivery.",
}


def create(role, online=False):
    folder = Path(
        os.environ.get("PARCEL_HOME", Path.home() / ".config" / "parcel-winterhack")
    )
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = folder / role
    if not key.exists():
        with os.fdopen(
            os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
        ) as f:
            f.write(secrets.token_hex(32))
    return Agent(
        loop=None if online else asyncio.get_running_loop(),
        name="Parcel " + role,
        seed=key.read_text().strip(),
        port=8620 + list(ROLES).index(role),
        host="127.0.0.1",
        mailbox=online,
        enable_agent_inspector=online,
        description=ROLES[role],
        report_events=False,
        publish_agent_details=online,
    )
