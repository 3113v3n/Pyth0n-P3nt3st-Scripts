"""Base interface that every AI backend driver must implement."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolCall:
    """Normalized tool-use request returned by any backend."""
    id:        str
    name:      str
    arguments: dict[str, Any]


@dataclass
class BackendResponse:
    """Normalized response from any backend."""
    text:       str
    stop_reason: str        # "end_turn" | "tool_use" | "max_tokens" | "stop"
    tool_calls: list[ToolCall] = field(default_factory=list)
    input_tokens:  int = 0
    output_tokens: int = 0


class BaseBackend(ABC):
    """Contract every AI backend driver must satisfy."""

    # Human-readable name for logging / config display.
    name: str = "base"

    @abstractmethod
    def ask(
        self,
        system: str,
        user:   str,
        *,
        max_tokens: int = 1024,
    ) -> str:
        """Single-turn text completion. Returns the model's reply as a string."""

    def chat(
        self,
        system:   str,
        messages: list[dict[str, Any]],
        *,
        tools:      list[dict[str, Any]] | None = None,
        max_tokens: int = 2048,
    ) -> BackendResponse:
        """Multi-turn chat with optional tool-use.

        Default implementation falls back to ``ask()`` for backends that don't
        support tool-use natively. Subclasses should override this.
        """
        user_content = str(messages[-1].get("content", "")) if messages else ""
        text = self.ask(system, user_content, max_tokens=max_tokens)
        return BackendResponse(text=text, stop_reason="end_turn")

    def get_token_usage(self) -> dict[str, int]:
        return {
            "input_tokens":  getattr(self, "_input_tokens", 0),
            "output_tokens": getattr(self, "_output_tokens", 0),
            "total_tokens":  getattr(self, "_input_tokens", 0) + getattr(self, "_output_tokens", 0),
        }

    def _init_token_counters(self) -> None:
        """Initialise the running usage totals. Call from subclass __init__."""
        self._input_tokens = 0
        self._output_tokens = 0

    def _record_usage(self, input_tokens: Any, output_tokens: Any) -> tuple[int, int]:
        """Accumulate running totals and return the delta for this call.

        ``get_token_usage()`` reports the cumulative total for telemetry, while
        the value carried on :class:`BackendResponse` must be the *delta* for
        that single call. The previous implementations returned the cumulative
        figure on every response, so any per-response consumer double-counted.
        """
        delta_in = max(0, int(input_tokens or 0))
        delta_out = max(0, int(output_tokens or 0))
        self._input_tokens = getattr(self, "_input_tokens", 0) + delta_in
        self._output_tokens = getattr(self, "_output_tokens", 0) + delta_out
        return delta_in, delta_out

    @property
    def supports_tool_use(self) -> bool:
        """Return True if this backend natively supports structured tool-use."""
        return False
