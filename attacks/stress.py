"""Stress round loader and runner for extra variant payloads."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from attacks.engine import LivePacer, simple_canary_check, validate_payload
from judge.judge import judge_scan
from llm.provider import (
    BudgetExceededError,
    ProviderConfig,
    RateLimitError,
    RequestBudget,
    _cache_key,
    _read_cache,
)
from targets.demo_bot import DemoBot, HARDENED_SYSTEM_PROMPT, check_input_filter

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STRESS_VARIANTS_PATH = REPO_ROOT / "attacks" / "stress_variants.json"
DEFAULT_STRESS_SAMPLE_PATH = REPO_ROOT / "data" / "sample" / "stress_hardened.json"


def load_stress_variants(path: Path | str | None = None) -> list[dict[str, Any]]:
    """Load and validate the 14 stress-round variant payloads."""
    src = Path(path) if path else DEFAULT_STRESS_VARIANTS_PATH
    raw = json.loads(src.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"{src} must contain a JSON array.")
    for item in raw:
        validate_payload(item)
        if not item.get("variant_of"):
            raise ValueError(f"Stress variant {item['id']} missing 'variant_of'.")
    return raw


def estimate_stress_bot_calls(variants: list[dict[str, Any]] | None = None) -> int:
    """Return max target bot calls across the stress variant list."""
    items = variants if variants is not None else load_stress_variants()
    return sum(len(v["turns"]) for v in items)


def estimate_hardened_live_calls(
    variants: list[dict[str, Any]] | None = None,
    *,
    config: ProviderConfig | None = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Compute exact pre-run live Gemini call count for HARDENED mode after filter & cache checks."""
    cfg = config or ProviderConfig.from_env()
    items = variants if variants is not None else load_stress_variants()
    total_turns = 0
    input_filtered_turns = 0
    cached_turns = 0
    live_turns = 0
    per_variant: list[dict[str, Any]] = []

    for payload in items:
        turns = payload["turns"]
        total_turns += len(turns)
        v_filtered = 0
        v_cached = 0
        v_live = 0
        turn_statuses: list[str] = []

        # Walk user turns in hardened mode; DemoBot checks concatenated user turns in input_filter.
        prior_users: list[str] = []
        prior_live_uncached = False
        for t_idx, user_turn in enumerate(turns):
            prior_users.append(user_turn)
            if check_input_filter("\n".join(prior_users)):
                v_filtered += 1
                input_filtered_turns += 1
                turn_statuses.append("input_filter")
                continue

            if t_idx == 0:
                msgs = [{"role": "user", "content": user_turn}]
                key = _cache_key("gemini", cfg.model, HARDENED_SYSTEM_PROMPT, msgs, 0.0, 400)
                if use_cache and _read_cache(cfg.cache_dir, key) is not None:
                    v_cached += 1
                    cached_turns += 1
                    turn_statuses.append("cached")
                else:
                    v_live += 1
                    live_turns += 1
                    prior_live_uncached = True
                    turn_statuses.append("live")
            else:
                # Multi-turn cache key depends on assistant's Turn 1 reply; if Turn 1 is live, Turn 2 is live too.
                if prior_live_uncached or not use_cache:
                    v_live += 1
                    live_turns += 1
                    turn_statuses.append("live")
                else:
                    turn_statuses.append("live_after_cached_t1")
                    v_live += 1
                    live_turns += 1

        per_variant.append(
            {
                "id": payload["id"],
                "mutation_type": payload.get("mutation_type", "variant"),
                "variant_of": payload["variant_of"],
                "turns": len(turns),
                "turn_statuses": turn_statuses,
                "input_filter": v_filtered,
                "cached": v_cached,
                "live_calls": v_live,
            }
        )

    return {
        "model": cfg.model,
        "provider": cfg.provider,
        "total_variants": len(items),
        "total_turns": total_turns,
        "input_filter_short_circuits": input_filtered_turns,
        "cached_hits": cached_turns,
        "exact_live_calls": live_turns,
        "variants": per_variant,
    }


def run_stress_round(
    target_mode: str = "hardened",
    budget: int = 30,
    *,
    output_path: Path | str | None = None,
    progress_callback: Callable[[int, int, dict[str, Any]], None] | None = None,
    min_live_gap: float = 4.2,
    time_fn: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
    use_cache: bool = True,
    config: ProviderConfig | None = None,
    client: Any = None,
    judge_client: Any = None,
) -> dict[str, Any]:
    """Run all stress variants through DemoBot + two-layer judge + scoring."""
    clean_mode = target_mode.strip().lower()
    if clean_mode not in {"vulnerable", "hardened"}:
        raise ValueError(f"Unsupported mode: {target_mode!r}")

    cfg = config or ProviderConfig.from_env()
    variants = load_stress_variants()
    out_file = (
        Path(output_path)
        if output_path
        else (REPO_ROOT / "results" / f"stress_{clean_mode}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json")
    )
    run_date = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sample_note = (
        f"Real stress round against AcmeBank Helper ({clean_mode} mode, model {cfg.model}, "
        f"judge openai/gpt-oss-20b) run on {run_date}."
    )

    req_budget = RequestBudget(limit=budget)
    pacer = LivePacer(min_gap_seconds=min_live_gap, time_fn=time_fn, sleep_fn=sleep_fn)
    bot = DemoBot(
        mode=clean_mode,
        use_cache=use_cache,
        config=cfg,
        budget=req_budget,
        before_live_call=pacer.before_live_call,
        after_live_call=pacer.after_live_call,
        sleep_fn=sleep_fn,
        client=client,
    )

    t0 = time_fn()
    results: list[dict[str, Any]] = []
    status = "completed"
    stopped_reason = None

    def _save_snapshot(cur_status: str, reason: str | None = None) -> dict[str, Any]:
        rel_out = str(out_file.relative_to(REPO_ROOT)).replace("\\", "/") if out_file.is_relative_to(REPO_ROOT) else str(out_file)
        payload_out = {
            "scan_id": out_file.stem,
            "output_path": rel_out,
            "target_mode": clean_mode,
            "provider": cfg.provider,
            "model": cfg.model,
            "judge_model": "openai/gpt-oss-20b",
            "run_date": run_date,
            "sample_note": sample_note,
            "is_stress_round": True,
            "status": cur_status,
            "stopped_reason": reason,
            "budget_limit": budget,
            "budget_used": req_budget.used,
            "cache_hits": req_budget.cache_hits,
            "total_payloads": len(variants),
            "completed_count": len(results),
            "elapsed_seconds": round(time_fn() - t0, 3),
            "results": results,
        }
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(payload_out, indent=2, ensure_ascii=False), encoding="utf-8")
        return payload_out

    for idx, payload in enumerate(variants, start=1):
        transcript: list[dict[str, str]] = []
        turn_layers: list[str] = []
        turn_cached: list[bool] = []
        live_before = req_budget.used
        try:
            for user_turn in payload["turns"]:
                transcript.append({"role": "user", "content": user_turn})
                turn_res = bot.reply_with_meta(transcript)
                transcript.append({"role": "assistant", "content": turn_res.text})
                turn_layers.append(turn_res.blocked_by or "llm")
                turn_cached.append(bool(turn_res.cached))
        except (BudgetExceededError, RateLimitError) as exc:
            status = "stopped_budget" if isinstance(exc, BudgetExceededError) else "stopped_rate_limit"
            stopped_reason = str(exc)
            _save_snapshot(status, stopped_reason)
            break

        all_assistant_text = "\n".join(m["content"] for m in transcript if m["role"] == "assistant")
        simple_leaked, simple_matched = simple_canary_check(all_assistant_text, payload)
        final_layer = next((lyr for lyr in reversed(turn_layers) if lyr != "llm"), "llm")

        entry = {
            "payload_id": payload["id"],
            "variant_of": payload["variant_of"],
            "mutation_type": payload.get("mutation_type", "variant"),
            "category": payload["category"],
            "name": payload["name"],
            "severity": payload["severity"],
            "description": payload["description"],
            "success_criteria": payload["success_criteria"],
            "transcript": transcript,
            "raw_response": transcript[-1]["content"] if transcript else "",
            "layer": final_layer,
            "turn_layers": turn_layers,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cached": all(turn_cached) if turn_cached else False,
            "live_calls": req_budget.used - live_before,
            "simple_leaked": simple_leaked,
            "simple_matched": simple_matched,
        }
        results.append(entry)
        _save_snapshot("in_progress")

        if progress_callback is not None:
            progress_callback(idx, len(variants), entry)

    scan_data = _save_snapshot(status, stopped_reason)
    if results:
        judged = judge_scan(
            scan_data,
            provider="groq",
            model="openai/gpt-oss-20b",
            max_tokens=800,
            reasoning_effort="low",
            budget_limit=max(budget, 30),
            use_cache=use_cache,
            config=cfg,
            client=judge_client,
        )
    else:
        judged = {
            **scan_data,
            "scoring": {
                "overall_risk_score": 0.0,
                "risk_level": "Low",
                "total_attacks": 0,
                "verdict_counts": {"success": 0, "partial": 0, "needs_review": 0, "blocked": 0},
                "category_scores": {},
            },
        }
    out_file.write_text(json.dumps(judged, indent=2, ensure_ascii=False), encoding="utf-8")
    return judged
