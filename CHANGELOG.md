# Changelog

All notable changes for each approved batch will be recorded here.

## Batch 0 (batch-0-approved)
- Created `redteam-scanner/` project skeleton, `venv` (Python 3.12.4), `requirements.txt`, `.gitignore`, and `.env.example` (repo branch later renamed to `main`).
- Verified Gemini (`google-genai` + `gemini-3.5-flash-lite`) and Groq (`groq` + `openai/gpt-oss-20b`) official docs and live API calls.
- Verified `pytest` skeleton check and `streamlit run app.py` HTTP 200 startup.

## Batch 1 (batch-1-approved)
- Implemented `llm/provider.py` (`chat`, `chat_with_meta`, `ProviderConfig.from_env`, `RequestBudget`, exponential backoff on 429/503, and SHA-256 disk cache).
- Verified happy path, simulated 429 rate-limit retries/exhaustion, cache hit + budget behavior, and live Gemini/Groq calls (`tests/test_provider.py`).
- Switched to solo-developer single-branch workflow on `main` and added system-prompt cache isolation test.
