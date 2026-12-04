# STATE
Current batch: 0 | Status: awaiting-approval
Last approved checkpoint: none

## Working (VERIFIED, with how it was verified)
- Skeleton in `redteam-scanner/` (`app.py`, `requirements.txt`, `.env.example`, `.gitignore`, `README.md`, `CHANGELOG.md`, `tests/test_skeleton.py`, package dirs).
- `venv` (Python 3.12.4) installed cleanly; `pytest -v` passed (1 passed in `tests/test_skeleton.py`).
- `streamlit run app.py --server.headless true --server.port 8511` returned HTTP 200.
- Gemini API (`google-genai` SDK, `client.models.generate_content`): `gemini-3.5-flash-lite` live call returned `'GEMINI_OK'` / `'OK'` (`gemini-3.8-flash` returned `503 UNAVAILABLE`). Docs: https://ai.google.dev/gemini-api/docs/models , https://ai.google.dev/gemini-api/docs/pricing , https://ai.google.dev/gemini-api/docs/rate-limits , https://ai.google.dev/gemini-api/docs/quickstart?lang=python
- Groq API (`groq` SDK, `client.chat.completions.create`): `openai/gpt-oss-20b` and `qwen/qwen3.8-27b` live calls returned `'OK'` (`llama-3.1-8b-instant` returned 404). Free Plan limits: 30 RPM, 1K RPD, 8K TPM, 200K TPD. Docs: https://console.groq.com/docs/models , https://console.groq.com/docs/rate-limits , https://console.groq.com/docs/quickstart

## Not working / known bugs
- `gemini-3.8-flash` returned transient `503 UNAVAILABLE` during Batch 0 test.
- `openai/gpt-oss-20b` is a reasoning model; tiny `max_tokens` (e.g. 30) returns empty `content` (`max_tokens >= 200` returned `'OK'`).

## UNVERIFIED claims
- Exact per-project Gemini Free Tier numeric RPM/RPD caps (docs defer to https://aistudio.google.com/rate-limit).

## Decisions made (and by whom)
- Primary model: `gemini-3.5-flash-lite` (Gemini); fallback: `openai/gpt-oss-20b` (Groq) (assistant, per user delegation, verified live).
- Subfolder `redteam-scanner/` on Windows + Python 3.12.4; AcmeBank Helper only; budget default 30 / max 60; disk cache; branch `redteam-scanner-mvp` (user/assistant).

## Open questions for me
- None for Batch 0. Reply `APPROVED BATCH 0` to proceed to Batch 1.

## Next batch: plan in 3 bullets
- Implement `llm/provider.py` (`chat(messages, system)`, exponential backoff on 429/503, request budget, on-disk JSON cache, provider swap via `.env`).
- Add unit/integration tests for happy path, simulated 429 rate-limit retry/error, and disk cache hit.
- Run Batch 1 acceptance tests, update `PROGRESS.md`, commit, and request approval.
