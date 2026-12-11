"""Pure-Stdlib Prompt-Cache Hit-Rate Simulator & Multi-Model Task-Routing Cost Optimizer.

Models exact Anthropic, OpenAI, Google Gemini, and DeepSeek cached-input read discounts
(0.10x-0.25x), cache-write premiums (1.25x ephemeral / 1.0x automatic / custom), TTL
eviction breaks, tiered multi-model task routing (T1/T2/T3), and runaway-loop blast radius
under TokenForge's local HTTP 429 hard session budget cap.

Zero third-party imports (100% Python 3.10+ standard library).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .pricing import MODEL_PRICING, ModelRate, calculate_call_cost, resolve_model_rate


@dataclass(frozen=True)
class RoutingTierSpec:
    """Specification for one workload tier in multi-model cost routing."""

    tier_id: str
    label: str
    weight: float
    model: str
    avg_input_tokens: int
    avg_output_tokens: int
    cache_hit_rate: float = 0.70


DEFAULT_ROUTING_TIERS: Tuple[RoutingTierSpec, ...] = (
    RoutingTierSpec(
        tier_id="T1",
        label="T1 Trivial / Classification & Extraction",
        weight=0.55,
        model="gemini-2.5-flash",
        avg_input_tokens=2500,
        avg_output_tokens=300,
        cache_hit_rate=0.60,
    ),
    RoutingTierSpec(
        tier_id="T2",
        label="T2 Standard Coding & Tool Use",
        weight=0.35,
        model="claude-sonnet-4-6",
        avg_input_tokens=8000,
        avg_output_tokens=900,
        cache_hit_rate=0.75,
    ),
    RoutingTierSpec(
        tier_id="T3",
        label="T3 Complex Architecture & Deep Reasoning",
        weight=0.10,
        model="claude-opus-4-6",
        avg_input_tokens=16000,
        avg_output_tokens=2000,
        cache_hit_rate=0.50,
    ),
)


def _clamp01(x: float) -> float:
    return max(0.0, min(1.0, float(x)))


def _effective_write_rate(rate: ModelRate, write_multiplier: Optional[float]) -> float:
    if write_multiplier is not None:
        return rate.input_per_1m * float(write_multiplier)
    return rate.cache_write_per_1m if rate.cache_write_per_1m > 0.0 else rate.input_per_1m


def simulate_prompt_cache(
    *,
    model: str = "claude-sonnet-4-6",
    prefix_tokens: int = 12000,
    dynamic_input_tokens: int = 2000,
    output_tokens: int = 800,
    turns_per_session: int = 12,
    cache_hit_rate: float = 0.85,
    ttl_evictions: int = 0,
    write_multiplier: Optional[float] = None,
    sessions_per_day: int = 25,
    pricing_registry: Optional[Dict[str, ModelRate]] = None,
) -> Dict[str, Any]:
    """Simulate exact prompt-cache economics, break-even turns, TTL eviction drag & hit-rate curve."""
    rate = resolve_model_rate(model, registry=pricing_registry)
    prefix = max(0, int(prefix_tokens))
    dyn_in = max(0, int(dynamic_input_tokens))
    out_tok = max(0, int(output_tokens))
    turns = max(1, int(turns_per_session))
    hit_rate = _clamp01(cache_hit_rate)
    evictions = max(0, min(int(ttl_evictions), max(0, turns - 1)))
    sessions = max(1, int(sessions_per_day))

    r_in = rate.input_per_1m * 1e-6
    r_read = rate.cached_input_per_1m * 1e-6
    w_per_1m = _effective_write_rate(rate, write_multiplier)
    r_write = w_per_1m * 1e-6
    r_out = rate.output_per_1m * 1e-6
    eff_write_mult = (w_per_1m / rate.input_per_1m) if rate.input_per_1m > 0.0 else 1.0
    eff_read_mult = (rate.cached_input_per_1m / rate.input_per_1m) if rate.input_per_1m > 0.0 else 1.0

    # Closed-form break-even cache reads per write cycle
    write_surcharge_per_tok = max(0.0, r_write - r_in)
    read_saving_per_tok = max(0.0, r_in - r_read)
    if write_surcharge_per_tok <= 0.0:
        be_reads_exact = 0.0
        be_min_turns = 2 if read_saving_per_tok > 0.0 else 1
    elif read_saving_per_tok <= 0.0:
        be_reads_exact = float("inf")
        be_min_turns = -1
    else:
        be_reads_exact = write_surcharge_per_tok / read_saving_per_tok
        be_min_turns = 1 + int(math.ceil(be_reads_exact - 1e-12))

    # Session costs (uncached vs cached with TTL evictions)
    uncached_session_usd = turns * ((prefix + dyn_in) * r_in + out_tok * r_out)
    write_turns = 1 + evictions
    avail_read_turns = max(0, turns - write_turns)

    def _cost_at_hit(h: float) -> float:
        h_c = _clamp01(h)
        hit_turns = h_c * avail_read_turns
        miss_turns = (1.0 - h_c) * avail_read_turns
        prefix_cost = prefix * (write_turns * r_write + hit_turns * r_read + miss_turns * r_in)
        non_prefix_cost = turns * (dyn_in * r_in + out_tok * r_out)
        return prefix_cost + non_prefix_cost

    cached_session_usd = _cost_at_hit(hit_rate)
    session_savings_usd = uncached_session_usd - cached_session_usd
    savings_pct = (session_savings_usd / uncached_session_usd * 100.0) if uncached_session_usd > 1e-12 else 0.0

    # Exact TTL eviction drag vs 0-eviction baseline at same hit rate
    zero_evict_avail = max(0, turns - 1)
    zero_evict_cost = (
        prefix * (1 * r_write + hit_rate * zero_evict_avail * r_read + (1.0 - hit_rate) * zero_evict_avail * r_in)
        + turns * (dyn_in * r_in + out_tok * r_out)
    )
    ttl_eviction_drag_usd = max(0.0, cached_session_usd - zero_evict_cost)

    # Break-even turns given current write_turns and hit_rate
    if write_surcharge_per_tok <= 0.0:
        be_turns_effective: Optional[int] = write_turns + 1 if (hit_rate > 0.0 and read_saving_per_tok > 0.0) else None
    elif hit_rate > 0.0 and read_saving_per_tok > 0.0:
        needed_avail = (write_turns * write_surcharge_per_tok) / (hit_rate * read_saving_per_tok)
        be_turns_effective = write_turns + int(math.ceil(needed_avail - 1e-12))
    else:
        be_turns_effective = None

    hit_rate_curve: List[Dict[str, float]] = []
    for h_pt in (0.0, 0.25, 0.50, 0.75, 0.90, 1.0):
        c_pt = _cost_at_hit(h_pt)
        s_pt = uncached_session_usd - c_pt
        hit_rate_curve.append(
            {
                "hit_rate_pct": round(h_pt * 100.0, 1),
                "session_cost_usd": round(c_pt, 6),
                "session_savings_usd": round(s_pt, 6),
                "savings_pct": round((s_pt / uncached_session_usd * 100.0) if uncached_session_usd > 1e-12 else 0.0, 2),
                "monthly_savings_usd": round(s_pt * sessions * 30.0, 2),
            }
        )

    monthly_uncached = uncached_session_usd * sessions * 30.0
    monthly_cached = cached_session_usd * sessions * 30.0
    monthly_savings = session_savings_usd * sessions * 30.0

    return {
        "ok": True,
        "model": rate.model,
        "provider": rate.provider,
        "rates_per_1m": {
            "input_usd": rate.input_per_1m,
            "cache_write_usd": round(w_per_1m, 4),
            "cache_read_usd": rate.cached_input_per_1m,
            "output_usd": rate.output_per_1m,
            "write_multiplier": round(eff_write_mult, 4),
            "read_multiplier": round(eff_read_mult, 4),
            "cache_discount_pct": rate.cache_discount_pct,
        },
        "inputs": {
            "prefix_tokens": prefix,
            "dynamic_input_tokens": dyn_in,
            "output_tokens": out_tok,
            "turns_per_session": turns,
            "cache_hit_rate": round(hit_rate, 4),
            "ttl_evictions": evictions,
            "sessions_per_day": sessions,
        },
        "break_even": {
            "reads_per_write_exact": round(be_reads_exact, 4) if math.isfinite(be_reads_exact) else None,
            "min_turns_1_write": be_min_turns if be_min_turns > 0 else None,
            "effective_turns_with_evictions": be_turns_effective,
            "write_turns": write_turns,
            "available_read_turns": avail_read_turns,
        },
        "session_economics": {
            "uncached_usd": round(uncached_session_usd, 6),
            "cached_usd": round(cached_session_usd, 6),
            "savings_usd": round(session_savings_usd, 6),
            "savings_pct": round(savings_pct, 2),
            "ttl_eviction_drag_usd": round(ttl_eviction_drag_usd, 6),
        },
        "monthly_economics": {
            "uncached_usd": round(monthly_uncached, 2),
            "cached_usd": round(monthly_cached, 2),
            "savings_usd": round(monthly_savings, 2),
            "annual_savings_usd": round(monthly_savings * 12.0, 2),
        },
        "hit_rate_curve": hit_rate_curve,
    }


def simulate_runaway_blast_radius(
    *,
    model: str = "claude-opus-4-6",
    base_input_tokens: int = 16000,
    context_growth_per_iter: int = 1500,
    output_tokens: int = 1800,
    loop_iterations: int = 40,
    session_cap_usd: float = 2.00,
    pricing_registry: Optional[Dict[str, ModelRate]] = None,
) -> Dict[str, Any]:
    """Compute unguarded vs HTTP-429-capped USD blast radius for a stuck agent retry loop."""
    rate = resolve_model_rate(model, registry=pricing_registry)
    iters = max(1, int(loop_iterations))
    cap = max(0.0, float(session_cap_usd))
    base_in = max(0, int(base_input_tokens))
    growth = max(0, int(context_growth_per_iter))
    out_tok = max(0, int(output_tokens))

    unguarded_total = 0.0
    capped_total = 0.0
    allowed_iters = 0
    trip_iteration: Optional[int] = None

    for i in range(iters):
        in_tok = base_in + i * growth
        call_usd, _, _, _ = calculate_call_cost(rate, input_tokens=in_tok, output_tokens=out_tok, cached_tokens=0)
        unguarded_total += call_usd
        if trip_iteration is None and (capped_total + call_usd) <= cap + 1e-12:
            capped_total += call_usd
            allowed_iters += 1
        elif trip_iteration is None:
            trip_iteration = i + 1

    prevented = max(0.0, unguarded_total - capped_total)
    reduction_pct = (prevented / unguarded_total * 100.0) if unguarded_total > 1e-12 else 0.0
    return {
        "model": rate.model,
        "loop_iterations": iters,
        "session_cap_usd": round(cap, 4),
        "unguarded_loop_usd": round(unguarded_total, 4),
        "capped_loop_usd": round(capped_total, 4),
        "prevented_usd": round(prevented, 4),
        "blast_radius_reduction_pct": round(reduction_pct, 2),
        "allowed_iterations": allowed_iters,
        "trip_iteration": trip_iteration,
        "http_429_triggered": trip_iteration is not None,
    }


def optimize_multi_model_routing(
    *,
    tasks_per_day: int = 1000,
    baseline_model: str = "claude-opus-4-6",
    baseline_cache_hit_rate: float = 0.0,
    tiers: Optional[Sequence[RoutingTierSpec]] = None,
    loop_iterations: int = 40,
    session_cap_usd: float = 2.00,
    pricing_registry: Optional[Dict[str, ModelRate]] = None,
) -> Dict[str, Any]:
    """Compute exact tiered multi-model routing savings vs single frontier model + 429 blast radius."""
    tier_specs = list(tiers) if tiers else list(DEFAULT_ROUTING_TIERS)
    if not tier_specs:
        raise ValueError("At least one routing tier must be specified")

    weight_sum = sum(max(0.0, float(t.weight)) for t in tier_specs)
    if weight_sum <= 0.0:
        raise ValueError("Sum of routing tier weights must be > 0")

    tasks = max(1, int(tasks_per_day))
    base_rate = resolve_model_rate(baseline_model, registry=pricing_registry)
    base_hit = _clamp01(baseline_cache_hit_rate)

    tier_rows: List[Dict[str, Any]] = []
    baseline_blended_per_task = 0.0
    routed_blended_per_task = 0.0

    for spec in tier_specs:
        w = max(0.0, float(spec.weight)) / weight_sum
        r = resolve_model_rate(spec.model, registry=pricing_registry)
        h = _clamp01(spec.cache_hit_rate)
        in_tok = max(0, int(spec.avg_input_tokens))
        out_tok = max(0, int(spec.avg_output_tokens))

        # Tier cost under routed model (with tier cache hit rate on 75% prefix share)
        cached_tok = int(round(in_tok * 0.75 * h))
        t_cost, _, _, _ = calculate_call_cost(r, input_tokens=in_tok, output_tokens=out_tok, cached_tokens=cached_tok)

        # Same task token volume under naive single-baseline frontier model
        b_cached = int(round(in_tok * 0.75 * base_hit))
        b_cost, _, _, _ = calculate_call_cost(base_rate, input_tokens=in_tok, output_tokens=out_tok, cached_tokens=b_cached)

        baseline_blended_per_task += w * b_cost
        routed_blended_per_task += w * t_cost

        daily_tasks_t = tasks * w
        daily_usd = daily_tasks_t * t_cost
        monthly_usd = daily_usd * 30.0
        base_monthly_t = daily_tasks_t * b_cost * 30.0

        tier_rows.append(
            {
                "tier_id": spec.tier_id,
                "label": spec.label,
                "weight_pct": round(w * 100.0, 2),
                "model": r.model,
                "provider": r.provider,
                "avg_input_tokens": in_tok,
                "avg_output_tokens": out_tok,
                "cache_hit_rate_pct": round(h * 100.0, 1),
                "cost_per_task_usd": round(t_cost, 6),
                "baseline_cost_per_task_usd": round(b_cost, 6),
                "daily_usd": round(daily_usd, 4),
                "monthly_usd": round(monthly_usd, 2),
                "baseline_monthly_usd": round(base_monthly_t, 2),
                "monthly_savings_usd": round(base_monthly_t - monthly_usd, 2),
            }
        )

    baseline_daily = baseline_blended_per_task * tasks
    routed_daily = routed_blended_per_task * tasks
    baseline_monthly = baseline_daily * 30.0
    routed_monthly = routed_daily * 30.0
    monthly_savings = baseline_monthly - routed_monthly
    savings_pct = (monthly_savings / baseline_monthly * 100.0) if baseline_monthly > 1e-12 else 0.0

    for row in tier_rows:
        row["share_of_routed_spend_pct"] = round(
            (row["daily_usd"] / routed_daily * 100.0) if routed_daily > 1e-12 else 0.0,
            2,
        )

    # Runaway blast-radius simulation on baseline frontier model under TokenForge HTTP 429 cap
    heaviest_tier = max(tier_specs, key=lambda s: s.avg_input_tokens)
    blast = simulate_runaway_blast_radius(
        model=base_rate.model,
        base_input_tokens=heaviest_tier.avg_input_tokens,
        output_tokens=heaviest_tier.avg_output_tokens,
        loop_iterations=loop_iterations,
        session_cap_usd=session_cap_usd,
        pricing_registry=pricing_registry,
    )

    return {
        "ok": True,
        "tasks_per_day": tasks,
        "baseline_model": base_rate.model,
        "baseline_cache_hit_rate_pct": round(base_hit * 100.0, 1),
        "blended_cost_per_task": {
            "baseline_usd": round(baseline_blended_per_task, 6),
            "routed_usd": round(routed_blended_per_task, 6),
            "savings_usd": round(baseline_blended_per_task - routed_blended_per_task, 6),
            "savings_pct": round(savings_pct, 2),
        },
        "monthly_economics": {
            "baseline_usd": round(baseline_monthly, 2),
            "routed_usd": round(routed_monthly, 2),
            "savings_usd": round(monthly_savings, 2),
            "annual_savings_usd": round(monthly_savings * 12.0, 2),
            "savings_pct": round(savings_pct, 2),
        },
        "tiers": tier_rows,
        "runaway_blast_radius": blast,
    }


def run_optimizer_bundle(
    *,
    cache_model: str = "claude-sonnet-4-6",
    prefix_tokens: int = 12000,
    dynamic_input_tokens: int = 2000,
    output_tokens: int = 800,
    turns_per_session: int = 12,
    cache_hit_rate: float = 0.85,
    ttl_evictions: int = 0,
    tasks_per_day: int = 1000,
    baseline_model: str = "claude-opus-4-6",
    t1_model: str = "gemini-2.5-flash",
    t2_model: str = "claude-sonnet-4-6",
    t3_model: str = "claude-opus-4-6",
    session_cap_usd: float = 2.00,
    pricing_registry: Optional[Dict[str, ModelRate]] = None,
) -> Dict[str, Any]:
    """Run both prompt-cache simulation and tiered multi-model routing optimization together."""
    custom_tiers = (
        RoutingTierSpec("T1", "T1 Trivial / Classification & Extraction", 0.55, t1_model, 2500, 300, 0.60),
        RoutingTierSpec("T2", "T2 Standard Coding & Tool Use", 0.35, t2_model, 8000, 900, 0.75),
        RoutingTierSpec("T3", "T3 Complex Architecture & Deep Reasoning", 0.10, t3_model, 16000, 2000, 0.50),
    )
    cache_rep = simulate_prompt_cache(
        model=cache_model,
        prefix_tokens=prefix_tokens,
        dynamic_input_tokens=dynamic_input_tokens,
        output_tokens=output_tokens,
        turns_per_session=turns_per_session,
        cache_hit_rate=cache_hit_rate,
        ttl_evictions=ttl_evictions,
        pricing_registry=pricing_registry,
    )
    routing_rep = optimize_multi_model_routing(
        tasks_per_day=tasks_per_day,
        baseline_model=baseline_model,
        tiers=custom_tiers,
        session_cap_usd=session_cap_usd,
        pricing_registry=pricing_registry,
    )
    return {
        "ok": True,
        "version": "1.1.0",
        "models_available": len(pricing_registry or MODEL_PRICING),
        "prompt_cache_simulation": cache_rep,
        "multi_model_routing": routing_rep,
    }


__all__ = [
    "DEFAULT_ROUTING_TIERS",
    "RoutingTierSpec",
    "optimize_multi_model_routing",
    "run_optimizer_bundle",
    "simulate_prompt_cache",
    "simulate_runaway_blast_radius",
]
