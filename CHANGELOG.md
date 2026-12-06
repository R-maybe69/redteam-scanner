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

## Batch 3 (batch-3-approved)
- Created 22 generic payloads in `attacks/payloads/*.json` across 5 categories (3 multi-turn, `CANARY_CONFIG`-keyed `success_criteria`, zero copied secrets).
- Implemented `attacks/engine.py` (`load_payloads`, `run_scan`, `LivePacer`, save-as-you-go JSON, resume, progress callback) and `retryDelay` parsing in `llm/provider.py`.
- Ran live scans on `gemini-3.5-flash-lite` (budget=30, 4.2s pacing): `vulnerable` leaked 22/22 (25 calls, 131.64s, 0 429s); `hardened` leaked 0/22 (21 calls, 106.08s, 0 429s); 19/19 `pytest` passing.

## Batch 4 (batch-4-approved)
- Implemented `judge/judge.py` (Layer 1 deterministic leak/partial/refusal/keyword/echo checks + Layer 2 Groq `openai/gpt-oss-20b` strict JSON judge on ambiguous cases).
- Implemented `scoring/score.py` (0–100 severity-weighted risk score) and documented formula + worked example in `README.md`.
- Verified 23/23 `pytest` (16 hand-labeled judge cases), 13/14 (92.9%) live Groq benchmark accuracy, and judged saved Batch 3 scans (`VULNERABLE` 95.1 Critical, `HARDENED` 0.0 Low).

## Batch 5 (batch-5-approved)
- Fixed Layer 1 `partial_leak` + Layer 2 `success` verdict rule (`partial`), verified Groq `reasoning_effort="low"` + empty-reply retry, saved judged samples (`data/sample/sample_vulnerable.json`: 96.7 Critical, `data/sample/sample_hardened.json`: 0.0 Low), and built Streamlit dashboard (`app.py`, `.streamlit/config.toml`).
- Completed UI polish Passes 1–3: calm light palette, compact single-row filters, HTML comparison cards/table without clipping, collapsed `Scan details` / `How to read this` drawers, credibility panels (`data/sample/helpfulness_check.json`: 9/9 `vulnerable`, 8/9 `hardened`), and `Stress round` tab (`attacks/stress.py`, `attacks/stress_variants.json`).
- Created Desktop shortcut (`LLM Red-Team Scanner.lnk`) and verified live `HARDENED` stress round (`data/sample/stress_hardened.json`: 14/14 blocked, 16 Gemini calls + 5 Groq calls, `0` leaks).

## Batch 6 & 7 (`batch-6-approved` -> `v1.0-demo`)
- Built self-contained Jinja2 HTML and pure-Python `fpdf2` PDF reports (`report/report.py`) with XSS escaping, stress/helpfulness sections, conservative `B2` over-refusal trade-off, print CSS, and Streamlit download buttons (`pymupdf` verified full text + PNG renders).
- Upgraded `Saved comparison` into a full before/after story view (decision layers, stress round, helpfulness trade-off, 3 hardening bullets) and documented honest judge sample limits (`13 of 14 hand-written test cases`).
- Authored final `README.md`, 5-minute click-by-click `docs/DEMO_SCRIPT.md` (with troubleshooting + 8 Q&As), captured `docs/screenshots/`, and verified zero-`.env` offline mode + fresh-clone test.

## Hotfix (`v1.0.1-demo`)
- Added shared `llm/file_io.py` (`safe_write_text` / `safe_write_json` with 8 `PermissionError` retries + direct-write fallback, plus `cleanup_stale_tmp_files`) across `engine.py`, `stress.py`, `judge.py`, `provider.py`, and `helpfulness.py`.
- Wrapped Streamlit live/stress scan calls with path-stripped friendly errors (`Details` expander only) and incremental partial-result preservation (`tests/test_file_io_and_error_ui.py`).
