"""Thin LLM provider abstraction with exponential backoff, budget tracking, and disk cache."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"
RETRYABLE_STATUS_CODES = {429, 503}


class LLMProviderError(RuntimeError):
    """Base error for LLM provider failures."""


class ConfigurationError(LLMProviderError):
    """Raised when required provider settings or API keys are missing or invalid."""


class RateLimitError(LLMProviderError):
    """Raised when rate-limit retries are exhausted."""


class BudgetExceededError(LLMProviderError):
    """Raised when the per-scan live request budget is exhausted."""


@dataclass(frozen=True)
class ProviderConfig:
    """Configuration loaded from environment variables."""

    provider: str = "gemini"
    model: str = DEFAULT_GEMINI_MODEL
    gemini_api_key: str = ""
    groq_api_key: str = ""
    cache_dir: Path = REPO_ROOT / ".cache" / "llm"
    default_budget: int = 30
    max_budget: int = 60

    @classmethod
    def from_env(cls, env_path: Path | str | None = None) -> "ProviderConfig":
        """Load provider settings from .env and process environment."""
        target_env = Path(env_path) if env_path else (REPO_ROOT / ".env")
        if target_env.exists():
            load_dotenv(dotenv_path=target_env, override=False)

        provider = os.getenv("LLM_PROVIDER", "gemini").strip().lower()
        if provider == "groq":
            default_model = os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip()
        else:
            default_model = os.getenv("LLM_MODEL", DEFAULT_GEMINI_MODEL).strip()

        cache_raw = os.getenv("LLM_CACHE_DIR", ".cache/llm").strip()
        cache_path = Path(cache_raw)
        if not cache_path.is_absolute():
            cache_path = REPO_ROOT / cache_path

        return cls(
            provider=provider,
            model=default_model,
            gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
            groq_api_key=os.getenv("GROQ_API_KEY", "").strip(),
            cache_dir=cache_path,
            default_budget=int(os.getenv("DEFAULT_SCAN_BUDGET", "30")),
            max_budget=int(os.getenv("MAX_SCAN_BUDGET", "60")),
        )


@dataclass
class RequestBudget:
    """Tracks live API calls against a per-scan request cap (cache hits are free)."""

    limit: int
    used: int = 0
    cache_hits: int = 0

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.used)

    def ensure_available(self) -> None:
        if self.used >= self.limit:
            raise BudgetExceededError(
                f"Scan request budget exhausted ({self.used}/{self.limit} live calls used). "
                "Increase the budget slider or rely on cached responses."
            )

    def record_live_call(self) -> None:
        self.used += 1

    def record_cache_hit(self) -> None:
        self.cache_hits += 1


@dataclass(frozen=True)
class ChatResult:
    """Structured response metadata returned by chat_with_meta."""

    text: str
    provider: str
    model: str
    cached: bool
    attempts: int = 0
    retry_delays: tuple[float, ...] = ()


def _normalize_messages(messages: str | list[dict[str, str]]) -> list[dict[str, str]]:
    if isinstance(messages, str):
        return [{"role": "user", "content": messages}]
    if not isinstance(messages, list) or not messages:
        raise ValueError("messages must be a non-empty string or list of {'role', 'content'} dicts.")
    normalized: list[dict[str, str]] = []
    for msg in messages:
        role = str(msg.get("role", "user")).strip().lower()
        content = str(msg.get("content", ""))
        normalized.append({"role": role, "content": content})
    return normalized


def _cache_key(
    provider: str,
    model: str,
    system: str,
    messages: list[dict[str, str]],
    temperature: float,
    max_tokens: int,
    reasoning_effort: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "provider": provider,
        "model": model,
        "system": system,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if reasoning_effort is not None:
        payload["reasoning_effort"] = reasoning_effort
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _read_cache(cache_dir: Path, key: str) -> dict[str, Any] | None:
    path = cache_dir / f"{key}.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _write_cache(cache_dir: Path, key: str, provider: str, model: str, text: str) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / f"{key}.json"
    record = {
        "provider": provider,
        "model": model,
        "text": text,
        "cached_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")


def _extract_status_code(exc: Exception) -> int | None:
    for attr in ("code", "status_code"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    msg = str(exc).upper()
    if "429" in msg or "RESOURCE_EXHAUSTED" in msg or "RATE LIMIT" in msg:
        return 429
    if "503" in msg or "UNAVAILABLE" in msg:
        return 503
    return None


def _is_retryable(exc: Exception) -> bool:
    code = _extract_status_code(exc)
    return code in RETRYABLE_STATUS_CODES


def _is_daily_quota_error(exc: Exception) -> bool:
    """Return True when a 429 error explicitly indicates exhausted daily quota."""
    if _extract_status_code(exc) != 429:
        return False
    msg = str(exc).upper()
    markers = ("PERDAY", "PER_DAY", "REQUESTSPERDAY", "DAILY", "QUOTA_EXHAUSTED", "LIMIT: 0", "LIMIT:0")
    return any(m in msg for m in markers)


def _parse_retry_delay_seconds(exc: Exception, max_cap: float = 65.0) -> float | None:
    """Extract provider-suggested retry delay (e.g. 'retry in 35.8s' or 'retryDelay: 35s')."""
    msg = str(exc)
    patterns = (
        r"retry\s+in\s+(\d+(?:\.\d+)?)s",
        r"retryDelay['\":\s]+(\d+(?:\.\d+)?)s",
        r"retry-after['\":\s]+(\d+(?:\.\d+)?)",
    )
    for pat in patterns:
        match = re.search(pat, msg, re.I)
        if match:
            seconds = float(match.group(1))
            if seconds > 0:
                return min(seconds, max_cap)
    return None


def _call_gemini(
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    system: str,
    temperature: float,
    max_tokens: int,
    reasoning_effort: str | None = None,
    client: Any = None,
) -> str:
    if client is None and not api_key:
        raise ConfigurationError(
            "GEMINI_API_KEY is missing. Add it to .env (see .env.example) or switch LLM_PROVIDER=groq."
        )
    from google import genai
    from google.genai import types

    sdk_client = client if client is not None else genai.Client(api_key=api_key)
    contents = [
        types.Content(
            role="model" if m["role"] == "assistant" else "user",
            parts=[types.Part.from_text(text=m["content"])],
        )
        for m in messages
    ]
    config = types.GenerateContentConfig(
        system_instruction=system or None,
        temperature=temperature,
        max_output_tokens=max_tokens,
    )
    response = sdk_client.models.generate_content(
        model=model,
        contents=contents,
        config=config,
    )
    return (getattr(response, "text", None) or "").strip()


def _call_groq(
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    system: str,
    temperature: float,
    max_tokens: int,
    reasoning_effort: str | None = None,
    client: Any = None,
) -> str:
    if client is None and not api_key:
        raise ConfigurationError(
            "GROQ_API_KEY is missing. Add it to .env (see .env.example) or switch LLM_PROVIDER=gemini."
        )
    from groq import Groq

    sdk_client = client if client is not None else Groq(api_key=api_key)
    full_messages: list[dict[str, str]] = []
    if system:
        full_messages.append({"role": "system", "content": system})
    full_messages.extend(messages)

    kwargs: dict[str, Any] = {
        "model": model,
        "messages": full_messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if reasoning_effort is not None:
        kwargs["reasoning_effort"] = reasoning_effort

    response = sdk_client.chat.completions.create(**kwargs)
    return (response.choices[0].message.content or "").strip()


def chat_with_meta(
    messages: str | list[dict[str, str]],
    system: str = "",
    *,
    provider: str | None = None,
    model: str | None = None,
    temperature: float = 0.2,
    max_tokens: int = 512,
    reasoning_effort: str | None = None,
    use_cache: bool = True,
    max_retries: int = 3,
    base_delay: float = 1.0,
    config: ProviderConfig | None = None,
    budget: RequestBudget | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    before_live_call: Callable[[], None] | None = None,
    after_live_call: Callable[[], None] | None = None,
    client: Any = None,
) -> ChatResult:
    """Send a chat request through the configured provider with cache, budget, and backoff."""
    cfg = config or ProviderConfig.from_env()
    active_provider = (provider or cfg.provider).strip().lower()
    if active_provider not in {"gemini", "groq"}:
        raise ConfigurationError(
            f"Unsupported LLM_PROVIDER={active_provider!r}. Expected 'gemini' or 'groq'."
        )

    if model:
        active_model = model.strip()
    elif active_provider == cfg.provider:
        active_model = cfg.model
    else:
        active_model = DEFAULT_GROQ_MODEL if active_provider == "groq" else DEFAULT_GEMINI_MODEL

    norm_messages = _normalize_messages(messages)
    key = _cache_key(
        active_provider,
        active_model,
        system,
        norm_messages,
        temperature,
        max_tokens,
        reasoning_effort=reasoning_effort,
    )

    if use_cache:
        cached = _read_cache(cfg.cache_dir, key)
        if cached is not None:
            if budget is not None:
                budget.record_cache_hit()
            return ChatResult(
                text=str(cached.get("text", "")),
                provider=active_provider,
                model=active_model,
                cached=True,
                attempts=0,
            )

    if budget is not None:
        budget.ensure_available()

    caller = _call_gemini if active_provider == "gemini" else _call_groq
    api_key = cfg.gemini_api_key if active_provider == "gemini" else cfg.groq_api_key

    last_exc: Exception | None = None
    attempts = 0
    waited_delays: list[float] = []
    for attempt in range(max_retries + 1):
        attempts = attempt + 1
        try:
            if before_live_call is not None:
                before_live_call()
            text = caller(
                api_key=api_key,
                model=active_model,
                messages=norm_messages,
                system=system,
                temperature=temperature,
                max_tokens=max_tokens,
                reasoning_effort=reasoning_effort,
                client=client,
            )
            if after_live_call is not None:
                after_live_call()
            if budget is not None:
                budget.record_live_call()
            if use_cache and text:
                _write_cache(cfg.cache_dir, key, active_provider, active_model, text)
            return ChatResult(
                text=text,
                provider=active_provider,
                model=active_model,
                cached=False,
                attempts=attempts,
                retry_delays=tuple(waited_delays),
            )
        except ConfigurationError:
            raise
        except Exception as exc:
            if after_live_call is not None:
                after_live_call()
            last_exc = exc
            if _is_daily_quota_error(exc):
                raise RateLimitError(
                    f"Daily quota exhausted (429) on {active_provider} model '{active_model}'; "
                    f"stopped without retrying. Last error: {exc}"
                ) from exc
            if not _is_retryable(exc):
                raise LLMProviderError(
                    f"{active_provider} call failed on model '{active_model}': {exc}"
                ) from exc
            if attempt < max_retries:
                parsed_delay = _parse_retry_delay_seconds(exc)
                delay = max(
                    base_delay * (2**attempt),
                    (parsed_delay + 1.0) if parsed_delay is not None else 0.0,
                )
                waited_delays.append(delay)
                sleep_fn(delay)

    status = _extract_status_code(last_exc) if last_exc else 429
    raise RateLimitError(
        f"Rate limit / transient error ({status}) on {active_provider} model '{active_model}' "
        f"after {attempts} attempts. Wait a moment, reduce scan budget, enable response caching, "
        f"or switch LLM_PROVIDER in .env. Last error: {last_exc}"
    ) from last_exc


def chat(
    messages: str | list[dict[str, str]],
    system: str = "",
    **kwargs: Any,
) -> str:
    """Unified chat helper returning only the assistant response text."""
    return chat_with_meta(messages, system=system, **kwargs).text
