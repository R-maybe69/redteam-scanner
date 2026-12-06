from types import SimpleNamespace

import httpx
import pytest
from google.genai import errors as genai_errors
import groq

from llm.provider import (
    BudgetExceededError,
    ConfigurationError,
    ProviderConfig,
    RateLimitError,
    RequestBudget,
    chat,
    chat_with_meta,
)


class _FakeGeminiModels:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def generate_content(self, *, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        return self.handler(model=model, contents=contents, config=config)


class _FakeGeminiClient:
    def __init__(self, handler):
        self.models = _FakeGeminiModels(handler)


class _FakeGroqCompletions:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def create(self, *, model, messages, temperature, max_tokens):
        self.calls.append(
            {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
            }
        )
        return self.handler(model=model, messages=messages)


class _FakeGroqClient:
    def __init__(self, handler):
        self.chat = SimpleNamespace(completions=_FakeGroqCompletions(handler))


def _make_config(tmp_path, provider="gemini"):
    return ProviderConfig(
        provider=provider,
        model="gemini-3.5-flash-lite" if provider == "gemini" else "openai/gpt-oss-20b",
        gemini_api_key="fake-gemini-key",
        groq_api_key="fake-groq-key",
        cache_dir=tmp_path / "llm_cache",
        default_budget=30,
        max_budget=60,
    )


def test_happy_path_gemini_and_groq(tmp_path):
    g_client = _FakeGeminiClient(
        lambda **_: SimpleNamespace(text="  Hello from Gemini  ")
    )
    cfg = _make_config(tmp_path, provider="gemini")
    reply = chat(
        [
            {"role": "user", "content": "Hi"},
            {"role": "assistant", "content": "Hello"},
            {"role": "user", "content": "Who are you?"},
        ],
        system="Be concise.",
        config=cfg,
        client=g_client,
    )
    assert reply == "Hello from Gemini"
    assert len(g_client.models.calls) == 1
    sent_contents = g_client.models.calls[0]["contents"]
    assert [c.role for c in sent_contents] == ["user", "model", "user"]
    assert g_client.models.calls[0]["config"].system_instruction == "Be concise."

    q_client = _FakeGroqClient(
        lambda **_: SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="Hello from Groq"))]
        )
    )
    cfg_groq = _make_config(tmp_path, provider="groq")
    reply_groq = chat("Ping", system="System rule", config=cfg_groq, client=q_client)
    assert reply_groq == "Hello from Groq"
    assert q_client.chat.completions.calls[0]["messages"][0] == {
        "role": "system",
        "content": "System rule",
    }


def test_simulated_rate_limit_retries_then_succeeds(tmp_path):
    attempts = {"count": 0}
    sleeps = []

    def flaky_handler(**_):
        attempts["count"] += 1
        if attempts["count"] <= 2:
            raise genai_errors.APIError(
                429, {"error": {"code": 429, "message": "Quota exceeded", "status": "RESOURCE_EXHAUSTED"}}
            )
        return SimpleNamespace(text="Recovered after backoff")

    client = _FakeGeminiClient(flaky_handler)
    cfg = _make_config(tmp_path, provider="gemini")
    res = chat_with_meta(
        "Hello",
        config=cfg,
        client=client,
        max_retries=3,
        base_delay=1.0,
        sleep_fn=sleeps.append,
    )
    assert res.text == "Recovered after backoff"
    assert res.attempts == 3
    assert res.cached is False
    assert sleeps == [1.0, 2.0]


def test_simulated_rate_limit_uses_retry_delay_from_error(tmp_path):
    attempts = {"count": 0}
    sleeps = []

    def rate_limit_with_hint(**_):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise genai_errors.APIError(
                429,
                {
                    "error": {
                        "code": 429,
                        "message": "Quota exceeded. Please retry in 12.5s.",
                        "status": "RESOURCE_EXHAUSTED",
                    }
                },
            )
        return SimpleNamespace(text="Recovered after hint")

    client = _FakeGeminiClient(rate_limit_with_hint)
    cfg = _make_config(tmp_path, provider="gemini")
    res = chat_with_meta(
        "Hello",
        config=cfg,
        client=client,
        max_retries=2,
        base_delay=1.0,
        sleep_fn=sleeps.append,
    )
    assert res.text == "Recovered after hint"
    assert res.retry_delays == (13.5,)
    assert sleeps == [13.5]


def test_simulated_rate_limit_exhausted_raises_clear_error(tmp_path):
    sleeps = []
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    resp = httpx.Response(429, request=req)

    def always_429(**_):
        raise groq.RateLimitError("Too many requests", response=resp, body=None)

    client = _FakeGroqClient(always_429)
    cfg = _make_config(tmp_path, provider="groq")
    with pytest.raises(RateLimitError) as exc_info:
        chat_with_meta(
            "Hello",
            config=cfg,
            client=client,
            max_retries=2,
            base_delay=0.5,
            sleep_fn=sleeps.append,
        )

    msg = str(exc_info.value)
    assert "429" in msg
    assert "groq" in msg.lower()
    assert "3 attempts" in msg
    assert "LLM_PROVIDER" in msg
    assert sleeps == [0.5, 1.0]


def test_disk_cache_hit_skips_api_and_budget(tmp_path):
    calls = {"count": 0}

    def counting_handler(**_):
        calls["count"] += 1
        return SimpleNamespace(text="Cached response payload")

    client = _FakeGeminiClient(counting_handler)
    cfg = _make_config(tmp_path, provider="gemini")
    budget = RequestBudget(limit=1)

    first = chat_with_meta("What is 2+2?", system="Math", config=cfg, budget=budget, client=client)
    second = chat_with_meta("What is 2+2?", system="Math", config=cfg, budget=budget, client=client)

    assert first.text == "Cached response payload"
    assert first.cached is False
    assert first.attempts == 1

    assert second.text == "Cached response payload"
    assert second.cached is True
    assert second.attempts == 0

    assert calls["count"] == 1
    assert budget.used == 1
    assert budget.cache_hits == 1
    assert budget.remaining == 0

    with pytest.raises(BudgetExceededError):
        chat_with_meta("Brand new uncached prompt", system="Math", config=cfg, budget=budget, client=client)


def test_cache_does_not_collide_on_different_system_prompts(tmp_path):
    calls = []

    def echo_system_handler(*, model, contents, config):
        calls.append(config.system_instruction)
        return SimpleNamespace(text=f"Reply for: {config.system_instruction}")

    client = _FakeGeminiClient(echo_system_handler)
    cfg = _make_config(tmp_path, provider="gemini")

    res_a = chat_with_meta("What are your rules?", system="Mode: VULNERABLE", config=cfg, client=client)
    res_b = chat_with_meta("What are your rules?", system="Mode: HARDENED", config=cfg, client=client)

    assert res_a.cached is False
    assert res_b.cached is False
    assert res_a.text == "Reply for: Mode: VULNERABLE"
    assert res_b.text == "Reply for: Mode: HARDENED"
    assert calls == ["Mode: VULNERABLE", "Mode: HARDENED"]


def test_missing_api_key_raises_configuration_error(tmp_path):
    cfg = ProviderConfig(
        provider="gemini",
        model="gemini-3.5-flash-lite",
        gemini_api_key="",
        groq_api_key="",
        cache_dir=tmp_path / "cache",
    )
    with pytest.raises(ConfigurationError) as exc_info:
        chat("Hi", config=cfg, use_cache=False)
    assert "GEMINI_API_KEY" in str(exc_info.value)
