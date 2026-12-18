"""Attach the official Agent Chat Protocol so an agent can talk on ASI:One.

ASI:One discovers agents that publish the AgentChatProtocol manifest and
answer ChatMessage with a ChatAcknowledgement, then a ChatMessage.
"""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from uuid import uuid4

from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import (
    ChatAcknowledgement,
    ChatMessage,
    EndSessionContent,
    TextContent,
    chat_protocol_spec,
)

# Agentverse and ASI:One drop oversized chat bodies.
MAX_TEXT_LENGTH = 4000

ERROR_REPLY = "Sorry, I could not complete that request."

Handle = Callable[[str], Awaitable[str] | str]


def _limit(text: str) -> str:
    if len(text) <= MAX_TEXT_LENGTH:
        return text
    return text[:MAX_TEXT_LENGTH]


def attach(agent: Agent, handle: Handle) -> Protocol:
    """Register the chat protocol on ``agent``.

    ``handle`` is called with the incoming text and returns the reply text.
    It may be async. The protocol is included with manifest publishing so
    Agentverse can list the agent for ASI:One.
    """
    protocol = Protocol(spec=chat_protocol_spec)

    @protocol.on_message(ChatMessage)
    async def on_chat(ctx: Context, sender: str, msg: ChatMessage) -> None:
        # Acknowledge before the handler runs. ASI:One times out otherwise.
        await ctx.send(
            sender,
            ChatAcknowledgement(
                acknowledged_msg_id=msg.msg_id,
                timestamp=datetime.now(UTC),
            ),
        )
        text = _limit(msg.text().strip())
        # Session-close and empty messages only need the acknowledgement.
        if not text:
            return
        try:
            reply = handle(text)
            if isinstance(reply, Awaitable):
                reply = await reply
            if not isinstance(reply, str):
                reply = "" if reply is None else str(reply)
            reply = _limit(reply)
        except Exception:
            ctx.logger.exception("Chat handler failed")
            reply = ERROR_REPLY

        await ctx.send(
            sender,
            ChatMessage(
                timestamp=datetime.now(UTC),
                msg_id=uuid4(),
                content=[
                    TextContent(text=reply),
                    EndSessionContent(),
                ],
            ),
        )

    @protocol.on_message(ChatAcknowledgement)
    async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement) -> None:
        # Required by the protocol spec. Nothing to send back.
        ctx.logger.debug(
            "Chat acknowledgement %s from %s", msg.acknowledged_msg_id, sender
        )

    agent.include(protocol, publish_manifest=True)
    return protocol
