"""Extracts model, prompt text and token usage from provider-shaped payloads."""
from __future__ import annotations

from typing import Any

from ..config import settings


def _collect(value: Any, out: list[str], budget: list[int]) -> None:
    if budget[0] <= 0:
        return
    if isinstance(value, str):
        out.append(value[: budget[0]])
        budget[0] -= len(value)
    elif isinstance(value, list):
        for item in value:
            _collect(item, out, budget)
    elif isinstance(value, dict):
        if value.get("type") in {"image", "image_url", "input_audio", "file", "document"}:
            return
        for k in ("text", "content", "input", "prompt", "query", "arguments"):
            if k in value:
                _collect(value[k], out, budget)


def prompt_text(body: dict[str, Any]) -> str:
    """Concatenated user-visible text of a request, capped to MAX_SCAN_CHARS."""
    out: list[str] = []
    budget = [settings.max_scan_chars]
    for field in ("system", "messages", "prompt", "input", "instructions"):
        if field in body:
            _collect(body[field], out, budget)
    for tool in body.get("tools") or []:
        if isinstance(tool, dict):
            for k in ("name", "description"):
                v = tool.get(k) or (tool.get("function") or {}).get(k) if isinstance(tool.get("function"), dict) else tool.get(k)
                if isinstance(v, str):
                    out.append(v[: max(0, budget[0])])
                    budget[0] -= len(v)
    return "\n".join(p for p in out if p)


def usage_of(payload: dict[str, Any]) -> tuple[int, int]:
    """(input_tokens, output_tokens) from an OpenAI- or Anthropic-shaped response."""
    u = payload.get("usage") or {}
    if not isinstance(u, dict):
        return 0, 0
    inp = u.get("input_tokens", u.get("prompt_tokens", 0)) or 0
    out = u.get("output_tokens", u.get("completion_tokens", 0)) or 0
    inp += (u.get("cache_read_input_tokens") or 0) + (u.get("cache_creation_input_tokens") or 0)
    try:
        return int(inp), int(out)
    except (TypeError, ValueError):
        return 0, 0
