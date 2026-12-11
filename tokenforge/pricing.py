"""LLM model pricing & prompt-cache discount registry (USD per 1,000,000 tokens).

Covers Gemini, Claude, GPT/o-series, DeepSeek, Qwen, Grok, and Llama models with
fuzzy version-suffix matching and optional user JSON overlay. Pure stdlib.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple


@dataclass(frozen=True)
class ModelRate:
    model: str
    provider: str
    input_per_1m: float  # Standard uncached input USD / 1M tokens
    cached_input_per_1m: float  # Prompt-cache hit input USD / 1M tokens
    output_per_1m: float  # Output / completion USD / 1M tokens
    cache_write_per_1m: float = 0.0  # Optional cache creation premium (Anthropic 1.25x)

    @property
    def cache_discount_pct(self) -> float:
        if self.input_per_1m <= 0.0:
            return 0.0
        return round((1.0 - self.cached_input_per_1m / self.input_per_1m) * 100.0, 1)


# Up-to-date public API list rates (USD per 1M tokens, Dec 2026 reference)
MODEL_PRICING: Dict[str, ModelRate] = {
    # Google Gemini
    "gemini-2.5-pro": ModelRate("gemini-2.5-pro", "google", 1.25, 0.3125, 10.00, 1.25),
    "gemini-2.5-flash": ModelRate("gemini-2.5-flash", "google", 0.15, 0.0375, 0.60, 0.15),
    "gemini-2.5-flash-lite": ModelRate("gemini-2.5-flash-lite", "google", 0.075, 0.01875, 0.30, 0.075),
    "gemini-2.0-flash": ModelRate("gemini-2.0-flash", "google", 0.10, 0.025, 0.40, 0.10),
    "gemini-3-pro": ModelRate("gemini-3-pro", "google", 2.00, 0.50, 12.00, 2.00),
    # Anthropic Claude
    "claude-opus-4-6": ModelRate("claude-opus-4-6", "anthropic", 15.00, 1.50, 75.00, 18.75),
    "claude-opus-4": ModelRate("claude-opus-4", "anthropic", 15.00, 1.50, 75.00, 18.75),
    "claude-sonnet-4-6": ModelRate("claude-sonnet-4-6", "anthropic", 3.00, 0.30, 15.00, 3.75),
    "claude-sonnet-4": ModelRate("claude-sonnet-4", "anthropic", 3.00, 0.30, 15.00, 3.75),
    "claude-3-7-sonnet": ModelRate("claude-3-7-sonnet", "anthropic", 3.00, 0.30, 15.00, 3.75),
    "claude-3-5-sonnet": ModelRate("claude-3-5-sonnet", "anthropic", 3.00, 0.30, 15.00, 3.75),
    "claude-3-5-haiku": ModelRate("claude-3-5-haiku", "anthropic", 0.80, 0.08, 4.00, 1.00),
    # OpenAI GPT & o-series
    "gpt-5": ModelRate("gpt-5", "openai", 2.50, 0.625, 10.00, 2.50),
    "gpt-4.1": ModelRate("gpt-4.1", "openai", 2.00, 0.50, 8.00, 2.00),
    "gpt-4.1-mini": ModelRate("gpt-4.1-mini", "openai", 0.40, 0.10, 1.60, 0.40),
    "gpt-4.1-nano": ModelRate("gpt-4.1-nano", "openai", 0.10, 0.025, 0.40, 0.10),
    "gpt-4o": ModelRate("gpt-4o", "openai", 2.50, 1.25, 10.00, 2.50),
    "gpt-4o-mini": ModelRate("gpt-4o-mini", "openai", 0.15, 0.075, 0.60, 0.15),
    "o3": ModelRate("o3", "openai", 10.00, 2.50, 40.00, 10.00),
    "o4-mini": ModelRate("o4-mini", "openai", 1.10, 0.275, 4.40, 1.10),
    # DeepSeek
    "deepseek-chat": ModelRate("deepseek-chat", "deepseek", 0.27, 0.07, 1.10, 0.27),
    "deepseek-reasoner": ModelRate("deepseek-reasoner", "deepseek", 0.55, 0.14, 2.19, 0.55),
    # Alibaba Qwen
    "qwen-max": ModelRate("qwen-max", "qwen", 1.60, 0.40, 6.40, 1.60),
    "qwen-plus": ModelRate("qwen-plus", "qwen", 0.40, 0.10, 1.20, 0.40),
    "qwen-turbo": ModelRate("qwen-turbo", "qwen", 0.05, 0.015, 0.20, 0.05),
    "qwen3-coder-plus": ModelRate("qwen3-coder-plus", "qwen", 0.50, 0.125, 2.00, 0.50),
    # xAI & Meta
    "grok-3": ModelRate("grok-3", "xai", 3.00, 0.75, 15.00, 3.00),
    "llama-3.3-70b": ModelRate("llama-3.3-70b", "meta", 0.59, 0.30, 0.79, 0.59),
}

DEFAULT_FALLBACK_RATE = ModelRate("unknown-default", "generic", 2.00, 0.50, 8.00, 2.00)

# Fast resolution cache keyed by raw model name
_SORTED_KEYS: Tuple[str, ...] = tuple(sorted(MODEL_PRICING.keys(), key=len, reverse=True))


def load_custom_pricing(path: Path) -> Dict[str, ModelRate]:
    """Merge user-supplied JSON pricing file over the built-in registry."""
    merged = dict(MODEL_PRICING)
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Custom pricing JSON must be an object mapping model_id -> rate fields")
    for model_id, cfg in raw.items():
        if not isinstance(cfg, dict):
            continue
        inp = float(cfg["input_per_1m"])
        cached = float(cfg.get("cached_input_per_1m", inp * 0.25))
        out = float(cfg["output_per_1m"])
        cw = float(cfg.get("cache_write_per_1m", inp))
        merged[model_id.lower()] = ModelRate(
            model=model_id.lower(),
            provider=str(cfg.get("provider", "custom")),
            input_per_1m=inp,
            cached_input_per_1m=cached,
            output_per_1m=out,
            cache_write_per_1m=cw,
        )
    return merged


def resolve_model_rate(
    model_name: str,
    registry: Optional[Dict[str, ModelRate]] = None,
    cache: Optional[Dict[str, ModelRate]] = None,
) -> ModelRate:
    """Resolve an API model identifier (with provider prefix or date suffix) to a ModelRate."""
    if cache is not None and model_name in cache:
        return cache[model_name]

    reg = registry if registry is not None else MODEL_PRICING
    low = (model_name or "").strip().lower()
    if "/" in low:
        low = low.rsplit("/", 1)[-1]
    if low in reg:
        rate = reg[low]
    else:
        rate = DEFAULT_FALLBACK_RATE
        keys = _SORTED_KEYS if registry is None else sorted(reg.keys(), key=len, reverse=True)
        for k in keys:
            if k in low:
                rate = reg[k]
                break

    if cache is not None:
        cache[model_name] = rate
    return rate


def calculate_call_cost(
    rate: ModelRate,
    input_tokens: int,
    output_tokens: int,
    cached_tokens: int = 0,
    cache_write_tokens: int = 0,
) -> Tuple[float, float, float, float]:
    """Return `(total_usd, uncached_input_usd, cached_input_usd, output_usd)`."""
    uncached = max(0, input_tokens - cached_tokens - cache_write_tokens)
    inv_1m = 1e-6
    in_usd = uncached * rate.input_per_1m * inv_1m + cache_write_tokens * (rate.cache_write_per_1m or rate.input_per_1m) * inv_1m
    ca_usd = cached_tokens * rate.cached_input_per_1m * inv_1m
    out_usd = output_tokens * rate.output_per_1m * inv_1m
    return in_usd + ca_usd + out_usd, in_usd, ca_usd, out_usd
