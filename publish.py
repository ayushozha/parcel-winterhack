"""Serve one public chat agent per process via Fetch mailboxes."""

import sys

from chat import attach
from identities import create

role = sys.argv[1]
agent = create(role, online=True)


async def respond(text):
    from privacy import guard, redact
    from support import draft

    if role == "Guard":
        issues = guard(text, {})
        return (
            "Hold for review. " + " ".join(issues)
            if issues
            else "No supported risk patterns detected."
        )
    masked, _ = redact(text)
    return masked if role == "Mask" else draft(masked)


attach(agent, respond)
if role == "Guard":
    from marketplace import connect

    connect(agent)
agent.run()
