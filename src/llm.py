"""Thin adapter between the agent loop and an LLM provider. To swap provider, write another
class with the same methods (start, next_turn, add_tool_results, add_user_message); agent.py stays the same."""
from dataclasses import dataclass

import anthropic

# USD per million tokens (input, output), from Anthropic's price list as of Oct 2026. Check before quoting.
PRICES_PER_MTOK = {"claude-opus-5-5": (4.00, 20.00),
                   "claude-haiku-5-5": (0.10, 0.50)}   # Haiku: prompts up to 100K tokens; $0.50 / $2.50 above


class LLMError(Exception):
    """Any provider failure (auth, network, bad request), in one provider-neutral type.
    auth is True when the provider rejected the API key, so a caller can explain the setup."""

    def __init__(self, message, auth=False):
        super().__init__(message)
        self.auth = auth


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict


@dataclass
class Turn:
    text: str
    tool_calls: list   # list of ToolCall
    stop: str          # "tool_use", "end_turn", "max_tokens", "refusal", ...
    input_tokens: int
    output_tokens: int
    model: str         # which model answered (differs from the requested one if a fallback ran)
    refusal: str = None   # refusal category from the provider (e.g. "cyber") when stop == "refusal"


class AnthropicAdapter:
    """Keeps the conversation in Anthropic's format, so thinking blocks are passed back unchanged."""

    def __init__(self, model="claude-opus-5-5", effort="high", max_tokens=16000, fallback=True):
        self.client = anthropic.AsyncAnthropic()   # reads ANTHROPIC_API_KEY from the environment
        self.model, self.effort, self.max_tokens, self.fallback = model, effort, max_tokens, fallback

    def start(self, system, user_text, tools):
        """tools: list of {"name", "description", "input_schema"} dicts, optionally "strict": True."""
        self.system = system
        self.tools = [{key: t[key] for key in ("name", "description", "input_schema", "strict") if key in t}
                      for t in tools]
        self.messages = [{"role": "user", "content": user_text}]

    async def next_turn(self):
        extra = {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"} if self.fallback else {}
        try:
            r = await self.client.beta.messages.create(
                model=self.model, max_tokens=self.max_tokens, system=self.system,
                tools=self.tools, messages=self.messages,
                output_config={"effort": self.effort}, **extra,
            )
        except anthropic.APIError as e:
            raise LLMError(f"{type(e).__name__}: {e}",
                           auth=isinstance(e, (anthropic.AuthenticationError, anthropic.PermissionDeniedError))) from None
        self.messages.append({"role": "assistant", "content": r.content})   # full content, thinking included
        refusal = None
        if r.stop_reason == "refusal":
            refusal = (r.stop_details.category if r.stop_details else None) or "unspecified"
        return Turn(
            text="".join(b.text for b in r.content if b.type == "text"),
            tool_calls=[ToolCall(b.id, b.name, b.input) for b in r.content if b.type == "tool_use"],
            stop=r.stop_reason,
            input_tokens=r.usage.input_tokens,
            output_tokens=r.usage.output_tokens,
            model=r.model,
            refusal=refusal,
        )

    def cost(self, input_tokens, output_tokens):
        """Estimated USD cost at the requested model's list price."""
        price_in, price_out = PRICES_PER_MTOK[self.model]
        return (input_tokens * price_in + output_tokens * price_out) / 1_000_000

    def add_tool_results(self, results):
        """results: list of (tool_call_id, text, is_error). All go back together in one message."""
        self.messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": call_id, "content": text, "is_error": is_error}
            for call_id, text, is_error in results
        ]})

    def add_user_message(self, text):
        """A plain user message after the model's last turn (used for the one report nudge)."""
        self.messages.append({"role": "user", "content": text})
