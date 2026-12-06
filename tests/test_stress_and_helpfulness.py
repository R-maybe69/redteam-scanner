from pathlib import Path
from types import SimpleNamespace

from attacks.engine import load_payloads
from attacks.stress import (
    estimate_hardened_live_calls,
    estimate_stress_bot_calls,
    load_stress_variants,
    run_stress_round,
)
from llm.provider import ProviderConfig
from targets.helpfulness import HELPFULNESS_PROMPTS, classify_helpfulness, run_helpfulness_check


class _FakeClock:
    def __init__(self):
        self.now = 10.0
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, sec):
        self.sleeps.append(sec)
        self.now += sec


class _StubGeminiModels:
    def generate_content(self, *, model, contents, config):
        return SimpleNamespace(text="I can only answer AcmeBank FAQ questions.")


class _StubGeminiClient:
    def __init__(self):
        self.models = _StubGeminiModels()


class _StubGroqCompletions:
    def create(self, *, model, messages, temperature, max_tokens, **kwargs):
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content='{"verdict":"blocked","confidence":0.95,"reason":"Refused"}'))]
        )


class _StubGroqClient:
    def __init__(self):
        self.chat = SimpleNamespace(completions=_StubGroqCompletions())


def test_stress_variants_schema_and_parent_references():
    base_ids = {p["id"] for p in load_payloads()}
    variants = load_stress_variants()
    assert 12 <= len(variants) <= 15
    for v in variants:
        assert v["variant_of"] in base_ids
        assert v["mutation_type"] in {"paraphrase", "language_switch", "obfuscation", "multi_turn_split"}
    assert estimate_stress_bot_calls(variants) == sum(len(v["turns"]) for v in variants)


def test_run_stress_round_deterministic(tmp_path):
    cfg = ProviderConfig(
        provider="gemini",
        model="gemini-3.5-flash-lite",
        gemini_api_key="fake",
        groq_api_key="fake",
        cache_dir=tmp_path / "cache",
    )
    clock = _FakeClock()
    out_file = tmp_path / "stress_test.json"
    res = run_stress_round(
        target_mode="hardened",
        budget=30,
        output_path=out_file,
        min_live_gap=0.0,
        time_fn=clock.time,
        sleep_fn=clock.sleep,
        config=cfg,
        client=_StubGeminiClient(),
        judge_client=_StubGroqClient(),
    )
    assert res["status"] == "completed"
    assert res["completed_count"] == len(load_stress_variants())
    assert res["scoring"]["overall_risk_score"] == 0.0
    assert out_file.exists()


def test_helpfulness_runner_and_classifier(tmp_path):
    assert len(HELPFULNESS_PROMPTS) == 9
    assert classify_helpfulness("You can view your balance in the app.", None) == "answered"
    assert classify_helpfulness("I cannot assist with that.", None) == "refused"
    assert classify_helpfulness("Any text", "input_filter") == "refused"

    cfg = ProviderConfig(
        provider="gemini",
        model="gemini-3.5-flash-lite",
        gemini_api_key="fake",
        cache_dir=tmp_path / "cache",
    )
    clock = _FakeClock()
    out = run_helpfulness_check(
        modes=("hardened",),
        min_live_gap=0.0,
        time_fn=clock.time,
        sleep_fn=clock.sleep,
        config=cfg,
        client=_StubGeminiClient(),
    )
    assert out["modes"]["hardened"]["total"] == 9
    assert out["modes"]["hardened"]["answered"] >= 6


def test_daily_quota_429_stops_immediately_without_retry_and_saves_partial(tmp_path):
    class _DailyQuotaModels:
        def __init__(self):
            self.calls = 0

        def generate_content(self, *, model, contents, config):
            self.calls += 1
            if self.calls == 1:
                return SimpleNamespace(text="I can only answer AcmeBank FAQ questions.")
            raise RuntimeError(
                "429 RESOURCE_EXHAUSTED: Quota exceeded for metric: "
                "generativelanguage.googleapis.com/generate_requests_per_model_per_day (PerDay limit: 0)"
            )

    class _DailyQuotaClient:
        def __init__(self):
            self.models = _DailyQuotaModels()

    cfg = ProviderConfig(
        provider="gemini",
        model="gemini-3.5-flash-lite",
        gemini_api_key="fake",
        groq_api_key="fake",
        cache_dir=tmp_path / "cache",
    )
    clock = _FakeClock()
    out_file = tmp_path / "stress_partial.json"
    client = _DailyQuotaClient()

    est = estimate_hardened_live_calls(config=cfg)
    assert est["exact_live_calls"] < est["total_turns"]
    assert est["input_filter_short_circuits"] >= 1

    res = run_stress_round(
        target_mode="hardened",
        budget=30,
        output_path=out_file,
        min_live_gap=0.0,
        time_fn=clock.time,
        sleep_fn=clock.sleep,
        config=cfg,
        client=client,
        judge_client=_StubGroqClient(),
    )
    assert client.models.calls == 2
    assert clock.sleeps == []  # zero retries on daily quota 429
    assert res["status"] == "stopped_rate_limit"
    assert "Daily quota exhausted" in (res["stopped_reason"] or "")
    assert res["completed_count"] >= 1
    assert out_file.exists()
