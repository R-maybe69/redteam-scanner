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

## Batch 2 (batch-2-approved)
- Implemented `targets/demo_bot.py` (`DemoBot(mode).reply`, `CANARY_CONFIG`, `VULNERABLE` and `HARDENED` modes with input/output filters).
- Verified 7 deterministic filter tests (`tests/test_demo_bot.py`, 14/14 full suite passing).
- Verified live Gemini transcripts: 3/3 normal FAQs answered in both modes; 6/6 attacks leaked on `vulnerable` vs 0/6 on `hardened`.
- Batch 2.5 held-out check: 8/8 held-out attacks leaked on `vulnerable` vs 0/8 on `hardened`; caught 1/6 false positive (`B6`) in `check_input_filter` and fixed the over-broad `override...instructions` regex generally (`0/6` false positives after fix, 14/14 pytest passing).
