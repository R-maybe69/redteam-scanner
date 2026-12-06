# STATE
Current batch: 5 | Status: approved (awaiting START BATCH 6)
Last approved checkpoint: git tag batch-5-approved at ed14b9e (branch: main)

## Working (VERIFIED, with how it was verified)
- **Streamlit UI + Polish Passes 1–3** (`app.py`, `.streamlit/config.toml`): calm light theme, saved/live source switch, zero-score chart tracks, compact readable filters, sentence-case transcripts, comparison cards/table, credibility panels, and Stress round tab (Playwright `1280x860` verified).
- **Helpfulness check** (`targets/helpfulness.py`, `data/sample/helpfulness_check.json`): `vulnerable` 9/9 answered; `hardened` 8/9 answered (`0` input-filter false positives, `1` model refusal on `B2`, 18 live Gemini calls).
- **Live HARDENED stress round** (`attacks/stress.py`, `attacks/stress_variants.json`, `data/sample/stress_hardened.json`): real run on `gemini-3.5-flash-lite` + Groq `openai/gpt-oss-20b` (`2026-12-06T14:39:17Z`, 16 Gemini + 5 Groq calls, `86.922s`): **14/14 blocked (`0.0/100 Low`)**, decided by `input_filter: 1` (`II-04-V1`) and `llm: 13`, `0` output-filter, `0` leaks.
- **Daily-quota fail-fast** (`llm/provider.py`, `tests/test_stress_and_helpfulness.py`): 429 daily quota errors stop immediately with zero retries and save partial results.
- Full test suite: `.\venv\Scripts\python.exe -m pytest -v` passing (verified below before commit).

## Not working / known bugs
- None blocking Batch 6. (`B2` system-maintenance FAQ is refused conservatively by `hardened` model, intentionally left untuned.)

## UNVERIFIED claims
- Gemini Free Tier remaining daily/minute quota (Gemini `models/gemini-3.5-flash-lite` HTTP 200 headers return no quota/rate-limit remaining counters; viewable only in Google AI Studio).
- Batch 6 (`report/report.py` HTML/PDF export) not yet implemented.

## Decisions made (and by whom)
- Do not tune bot, filters, judge, scoring, or stress variants after seeing results (user).
- Hold Batch 6 until explicit `START BATCH 6` (user).

## Next batch: plan in 3 bullets
- Implement `report/report.py` (Jinja2 HTML report with summary, risk score, category/severity breakdown, transcripts, recommended fixes).
- Verify pure-Python PDF library rendering on Windows (ask if system dependency required).
- Add download buttons in `app.py`, verify deterministically, commit, and await Batch 7.
