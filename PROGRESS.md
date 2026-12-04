# STATE
Current batch: 1 | Status: awaiting-approval
Last approved checkpoint: git tag batch-0-approved

## Working (VERIFIED, with how it was verified)
- `llm/provider.py` implemented with `chat(messages, system)`, `chat_with_meta(...)`, `ProviderConfig.from_env()`, `RequestBudget`, exponential backoff on 429/503, and SHA-256 disk cache.
- `pytest -v`: `6 passed in 0.52s` (`tests/test_provider.py` covering happy path for Gemini & Groq, simulated 429 retry recovery + exhausted `RateLimitError`, disk cache hit skipping API/budget, `BudgetExceededError`, and missing API key `ConfigurationError`, plus `tests/test_skeleton.py`).
- Live `.env` verification: Gemini `gemini-3.5-flash-lite` returned `'PROVIDER_GEMINI_OK'` (`cached=False`), repeat call returned `'PROVIDER_GEMINI_OK'` (`cached=True`, `attempts=0`), Groq `openai/gpt-oss-20b` returned `'PROVIDER_GROQ_OK'` (`RequestBudget(limit=5, used=2, cache_hits=1)`).

## Not working / known bugs
- None observed in Batch 1.

## UNVERIFIED claims
- `targets/demo_bot.py` not yet implemented (Batch 2).

## Decisions made (and by whom)
- Cache hits do not consume `RequestBudget` so repeat demos stay within quota (assistant).
- Default `max_tokens=512` to avoid empty content on Groq reasoning model `openai/gpt-oss-20b` (assistant, verified in Batch 0/1).

## Open questions for me
- None for Batch 1. Reply `APPROVED BATCH 1` to proceed to Batch 2.

## Next batch: plan in 3 bullets
- Implement `targets/demo_bot.py` ("AcmeBank Helper") with fake canary secrets and `VULNERABLE` vs `HARDENED` toggle.
- Add tests in `tests/test_demo_bot.py` and run real LLM transcripts (normal question + manual attack succeeding on VULNERABLE and failing on HARDENED).
- Update `PROGRESS.md`, commit Batch 2, and await `APPROVED BATCH 2`.
