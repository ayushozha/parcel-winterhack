"""Tests for attaching the official chat protocol."""

import asyncio
import logging

from uagents import Agent, Protocol
from uagents_core.contrib.protocols.chat import (
    ChatAcknowledgement,
    ChatMessage,
    EndSessionContent,
    TextContent,
    chat_protocol_spec,
)
from uagents_core.models import Model

from chat import ERROR_REPLY, MAX_TEXT_LENGTH, attach

SENDER = "agent1qsender0000000000000000000000000000000000000000000000000000"


class FakeCtx:
    def __init__(self) -> None:
        self.sent: list[tuple[str, object]] = []
        self.logger = logging.getLogger("test_chat")

    async def send(self, destination: str, message: object, timeout: int = 0) -> None:
        self.sent.append((destination, message))


def _agent() -> Agent:
    # Own loop so Agent() does not depend on the thread's default loop.
    # asyncio.run() in a test closes that default loop.
    loop = asyncio.new_event_loop()
    return Agent(
        name="parcel-chat-test",
        seed="parcel-hackathon-chat-test-seed",
        port=8123,
        mailbox=False,
        endpoint=["http://127.0.0.1:8123/submit"],
        enable_agent_inspector=False,
        loop=loop,
    )


def _handler(protocol: Protocol, model: type) -> object:
    digest = Model.build_schema_digest(model)
    return protocol.signed_message_handlers[digest]


def _cancel_pending(agent: Agent) -> None:
    # include() schedules manifest publishing on the agent's loop.
    # Cancel it before the loop runs so the test never hits the network.
    loop = agent._loop
    pending = list(asyncio.all_tasks(loop))
    for task in pending:
        task.cancel()
    if pending and not loop.is_running():
        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
    if not loop.is_closed():
        loop.close()


def test_attach_publishes_official_chat_protocol() -> None:
    agent = _agent()
    try:

        async def handle(text: str) -> str:
            return text

        protocol = attach(agent, handle)
    finally:
        _cancel_pending(agent)

    official = Protocol(spec=chat_protocol_spec)
    assert protocol.spec.name == "AgentChatProtocol"
    assert protocol.spec.version == "0.3.0"
    assert protocol.digest == official.digest
    assert protocol.digest in agent.protocols
    assert protocol.verify() is True
    assert Model.build_schema_digest(ChatMessage) in protocol.signed_message_handlers
    assert (
        Model.build_schema_digest(ChatAcknowledgement)
        in protocol.signed_message_handlers
    )


def test_message_is_acknowledged_then_answered() -> None:
    agent = _agent()
    seen: list[str] = []

    async def handle(text: str) -> str:
        seen.append(text)
        return f"echo {text}"

    try:
        protocol = attach(agent, handle)
        ctx = FakeCtx()
        incoming = ChatMessage(content=[TextContent(text="hello")])

        async def run() -> None:
            await _handler(protocol, ChatMessage)(ctx, SENDER, incoming)

        asyncio.run(run())
    finally:
        _cancel_pending(agent)

    assert seen == ["hello"]
    assert len(ctx.sent) == 2
    ack_dest, ack = ctx.sent[0]
    reply_dest, reply = ctx.sent[1]
    assert ack_dest == SENDER
    assert isinstance(ack, ChatAcknowledgement)
    assert ack.acknowledged_msg_id == incoming.msg_id
    assert ack.timestamp.tzinfo is not None
    assert reply_dest == SENDER
    assert isinstance(reply, ChatMessage)
    assert reply.text() == "echo hello"
    assert isinstance(reply.content[1], EndSessionContent)


def test_handler_error_still_acknowledges() -> None:
    agent = _agent()

    async def handle(text: str) -> str:
        raise RuntimeError(f"boom {text}")

    try:
        protocol = attach(agent, handle)
        ctx = FakeCtx()
        incoming = ChatMessage(content=[TextContent(text="fail")])

        async def run() -> None:
            await _handler(protocol, ChatMessage)(ctx, SENDER, incoming)

        asyncio.run(run())
    finally:
        _cancel_pending(agent)

    assert isinstance(ctx.sent[0][1], ChatAcknowledgement)
    assert ctx.sent[0][1].acknowledged_msg_id == incoming.msg_id
    assert ctx.sent[1][1].text() == ERROR_REPLY
    assert isinstance(ctx.sent[1][1].content[1], EndSessionContent)


def test_text_is_limited_on_input_and_output() -> None:
    agent = _agent()
    seen: list[str] = []

    async def handle(text: str) -> str:
        seen.append(text)
        return "y" * (MAX_TEXT_LENGTH + 25)

    try:
        protocol = attach(agent, handle)
        ctx = FakeCtx()
        incoming = ChatMessage(content=[TextContent(text="x" * (MAX_TEXT_LENGTH + 50))])

        async def run() -> None:
            await _handler(protocol, ChatMessage)(ctx, SENDER, incoming)

        asyncio.run(run())
    finally:
        _cancel_pending(agent)

    assert seen == ["x" * MAX_TEXT_LENGTH]
    assert ctx.sent[1][1].text() == "y" * MAX_TEXT_LENGTH


def test_acknowledgement_does_not_call_handle() -> None:
    agent = _agent()
    called = False

    async def handle(text: str) -> str:
        nonlocal called
        called = True
        return text

    try:
        protocol = attach(agent, handle)
        ctx = FakeCtx()
        incoming = ChatMessage(content=[TextContent(text="hi")])
        ack = ChatAcknowledgement(acknowledged_msg_id=incoming.msg_id)

        async def run() -> None:
            await _handler(protocol, ChatAcknowledgement)(ctx, SENDER, ack)

        asyncio.run(run())
    finally:
        _cancel_pending(agent)

    assert called is False
    assert ctx.sent == []


def test_empty_message_is_acknowledged_without_a_reply() -> None:
    agent = _agent()
    called = False

    async def handle(text: str) -> str:
        nonlocal called
        called = True
        return text

    try:
        protocol = attach(agent, handle)
        ctx = FakeCtx()
        incoming = ChatMessage(content=[EndSessionContent()])

        async def run() -> None:
            await _handler(protocol, ChatMessage)(ctx, SENDER, incoming)

        asyncio.run(run())
    finally:
        _cancel_pending(agent)

    assert called is False
    assert len(ctx.sent) == 1
    assert isinstance(ctx.sent[0][1], ChatAcknowledgement)
    assert ctx.sent[0][1].acknowledged_msg_id == incoming.msg_id


def test_sync_handle_and_non_string_reply() -> None:
    agent = _agent()

    def handle(text: str) -> str:
        return 7  # type: ignore[return-value]

    try:
        protocol = attach(agent, handle)
        ctx = FakeCtx()
        incoming = ChatMessage(content=[TextContent(text="n")])

        async def run() -> None:
            await _handler(protocol, ChatMessage)(ctx, SENDER, incoming)

        asyncio.run(run())
    finally:
        _cancel_pending(agent)

    assert ctx.sent[1][1].text() == "7"
