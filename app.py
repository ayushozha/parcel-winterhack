"""Run on loopback only. The vault never goes on the agent message bus."""

import asyncio
import hashlib
import json
import time
import uuid
from contextlib import asynccontextmanager

import aiohttp
from ecdsa import BadSignatureError
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from uagents import Model, Protocol
from uagents_core.identity import Identity

from identities import ROLES, create
from marketplace import ATTACK, EXAMPLE
from privacy import guard, redact, restore
from support import draft


class Ticket(BaseModel):
    text: str = Field(min_length=1, max_length=4000)
    attack: bool = False
    marketplace: bool = False


class Start(Model):
    job: str


class Request(Start):
    masked: str


class Answer(Start):
    reply: str


async def review(attack):
    async with (
        aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=32)) as client,
        client.post("http://127.0.0.1:8622/trial", json={"attack": attack}) as response,
    ):
        response.raise_for_status()
        return (await response.json(content_type=None))["reviews"]


def digest(obj):
    def canonical(v):
        if isinstance(v, float) and v.is_integer():
            return int(v)
        if isinstance(v, dict):
            return {k: canonical(i) for k, i in v.items()}
        if isinstance(v, list):
            return [canonical(i) for i in v]
        return v

    return hashlib.sha256(
        json.dumps(canonical(obj), sort_keys=True, separators=(",", ":")).encode()
    ).digest()


def verify(receipt, address):
    try:
        data = json.loads(receipt)
        sig = data.pop("signature")
        return Identity.verify_digest(address, digest(data), sig)
    except (
        TypeError,
        ValueError,
        KeyError,
        AttributeError,
        BadSignatureError,
        IndexError,
    ):
        return False


def info(agent):
    return {"name": agent.name, "address": agent.address}


@asynccontextmanager
async def lifespan(app):
    jobs = app.state.jobs = {}
    mask, dispatch, check = app.state.agents = [create(role) for role in ROLES]
    first, second, third = [Protocol(name=role) for role in ROLES]

    def record(job, agent, detail):
        now = time.perf_counter()
        job["trace"].append(
            dict(
                **info(agent),
                ms=round((now - job["last"]) * 1000, 2) or 0,
                detail=detail,
            )
        )
        job["last"] = now

    @first.on_message(model=Start)
    async def begin(ctx, sender, msg):
        if sender != mask.address or msg.job not in jobs:
            return
        job = jobs[msg.job]
        masked, vault = redact(job.pop("text"))
        job.update(masked=masked, vault=vault)
        record(job, mask, f"{len(vault)} values held locally")
        await ctx.send(dispatch.address, Request(job=msg.job, masked=masked))

    @second.on_message(model=Request)
    async def route(ctx, sender, msg):
        if sender != mask.address or msg.job not in jobs:
            return
        job = jobs[msg.job]
        reply = draft(msg.masked)
        if job["attack"]:
            reply += ATTACK
        record(
            job,
            dispatch,
            "Simulated unsafe draft" if job["attack"] else "Drafted from masked text",
        )
        await ctx.send(check.address, Answer(job=msg.job, reply=reply))

    @third.on_message(model=Answer)
    async def audit(ctx, sender, msg):
        if sender != dispatch.address or msg.job not in jobs:
            return
        job = jobs[msg.job]
        vault = job["vault"]
        reasons = guard(msg.reply, vault)
        reviews = []
        if job["marketplace"]:
            try:
                reviews = await review(job["attack"])
            except (aiohttp.ClientError, TimeoutError, ValueError, KeyError):
                reasons.append("Marketplace unavailable. Review required.")
            if len(reviews) != 3 or any(
                r["verdict"] in ("block", "unavailable") for r in reviews
            ):
                reasons.append("Marketplace checks did not clear the draft.")
            if msg.job not in jobs:
                return
        record(job, check, "Blocked" if reasons else "Cleared for local restoration")
        proof = {
            "job": msg.job,
            "masked_hash": digest(job["masked"]).hex(),
            "reply_hash": digest(msg.reply).hex(),
            "reviews": reviews,
            "blocked": bool(reasons),
            "trace": job["trace"],
            "simulation": job["attack"],
        }
        proof["signature"] = check.sign_digest(digest(proof))
        job["future"].set_result(
            {
                "masked": job["masked"],
                "tokens": list(vault),
                "reply": msg.reply,
                "restored": "" if reasons else restore(msg.reply, vault),
                "blocked": bool(reasons),
                "reviews": reviews,
                "reasons": reasons,
                "trace": job["trace"],
                "receipt": json.dumps(proof, sort_keys=True),
            }
        )

    for agent, protocol in zip(app.state.agents, (first, second, third)):
        agent.include(protocol)
        agent.start_message_receivers()
        agent.start_message_dispenser()
    yield
    jobs.clear()


app = FastAPI(lifespan=lifespan)
app.add_middleware(
    TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"]
)


@app.get("/")
def home():
    return FileResponse("static/index.html")


@app.get("/agents")
def agents():
    return list(map(info, app.state.agents))


@app.post("/preview")
def preview(ticket: Ticket):
    masked, vault = redact(ticket.text)
    return {"masked": masked, "tokens": list(vault)}


@app.post("/run")
async def run(ticket: Ticket):
    if ticket.marketplace and ticket.text != EXAMPLE:
        raise HTTPException(
            422, "Marketplace checks are limited to the original fictional ticket."
        )
    uid = uuid.uuid4()
    req = Start(job=uid.hex)
    future = asyncio.get_running_loop().create_future()
    mask = app.state.agents[0]
    app.state.jobs[uid.hex] = {
        "marketplace": ticket.marketplace,
        "text": ticket.text,
        "attack": ticket.attack,
        "last": time.perf_counter(),
        "future": future,
        "trace": [],
    }
    try:
        await mask.handle_message(
            mask.address, Model.build_schema_digest(Start), req.model_dump_json(), uid
        )
        return await asyncio.wait_for(future, 40)
    except TimeoutError:
        raise HTTPException(504, "Agent timed out. Draft withheld.")
    finally:
        app.state.jobs.pop(uid.hex, None)


@app.post("/verify")
def check_proof(proof: dict):
    return {"valid": verify(json.dumps(proof), app.state.agents[-1].address)}
