import asyncio
import json

import pytest

import app
from marketplace import EXAMPLE


def test_pipeline(tmp_path, monkeypatch):
    monkeypatch.setenv("PARCEL_HOME", str(tmp_path))

    async def exercise():
        async with app.lifespan(app.app):
            normal, bad = await asyncio.gather(
                *(app.run(app.Ticket(text=EXAMPLE, attack=a)) for a in [False, True])
            )
            assert len(normal["tokens"]) == 4 and "Maya Chen" in normal["restored"]
            assert bad["blocked"] and bad["restored"] == ""
            assert "AB12345" not in normal["receipt"] and "Maya" not in normal["masked"]
            assert len({x["address"] for x in normal["trace"]}) == 3
            p = json.loads(bad["receipt"])
            assert app.check_proof(p)["valid"]
            p["blocked"] = False
            assert not app.check_proof(p)["valid"]
            with pytest.raises(app.HTTPException):
                await app.run(app.Ticket(text="Private input", marketplace=True))

            async def unavailable(_):
                raise TimeoutError()

            monkeypatch.setattr(app, "review", unavailable)
            assert (await app.run(app.Ticket(text=EXAMPLE, marketplace=True)))[
                "blocked"
            ]
            assert not app.app.state.jobs

    asyncio.run(exercise())
