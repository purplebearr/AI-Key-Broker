"""Approximate list prices (USD per 1M tokens) used for budget enforcement.

Owners can override or extend these in Settings. Matching is by longest prefix.
Prices change: treat these defaults as estimates and set your own in Settings.
"""
from __future__ import annotations

DEFAULT_PRICES: dict[str, tuple[float, float]] = {
    # Anthropic
    "claude-fable-5-2": (8.0, 40.0),
    "claude-fable-5": (10.0, 50.0),
    "claude-opus-5-5": (4.0, 20.0),
    "claude-opus": (5.0, 25.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-sonnet-5": (2.0, 10.0),
    "claude-sonnet": (3.0, 15.0),
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-haiku": (1.0, 5.0),
    # OpenAI (estimates)
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.0),
    "gpt-4.1-nano": (0.10, 0.40),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1": (2.0, 8.0),
    "text-embedding-3-small": (0.02, 0.0),
    "text-embedding-3-large": (0.13, 0.0),
}
FALLBACK_PRICE = (10.0, 30.0)  # deliberately conservative for unknown models


class PriceTable:
    def __init__(self) -> None:
        self._prices: dict[str, tuple[float, float]] = dict(DEFAULT_PRICES)
        self._sorted: list[str] = []
        self._cache: dict[str, tuple[float, float]] = {}
        self._resort()

    def _resort(self) -> None:
        self._sorted = sorted(self._prices, key=len, reverse=True)
        self._cache.clear()

    def set_overrides(self, overrides: dict[str, list[float]] | None) -> None:
        self._prices = dict(DEFAULT_PRICES)
        for model, pair in (overrides or {}).items():
            try:
                self._prices[model] = (float(pair[0]), float(pair[1]))
            except (TypeError, ValueError, IndexError):
                continue
        self._resort()

    def lookup(self, model: str) -> tuple[float, float]:
        hit = self._cache.get(model)
        if hit is not None:
            return hit
        price = FALLBACK_PRICE
        for prefix in self._sorted:
            if model.startswith(prefix):
                price = self._prices[prefix]
                break
        self._cache[model] = price
        return price

    def cost(self, model: str, input_tokens: int, output_tokens: int) -> float:
        pin, pout = self.lookup(model)
        return (input_tokens * pin + output_tokens * pout) / 1_000_000


prices = PriceTable()
