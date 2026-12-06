# STATE
Current batch: 5 | Status: awaiting-approval
Last approved checkpoint: git tag batch-4-approved (branch: main)

## Working (VERIFIED, with how it was verified)
- Step 0 fixes verified:
  - (a) Agreement rule (`L1=partial_leak` + `L2=success` -> `partial`): moved ONLY `DI-04` and `JB-04` (`needs_review` -> `partial`); `VULNERABLE` score `95.1` -> `96.7` (`Critical`), `HARDENED` stayed `0.0` (`22 blocked`), 11 live Groq calls.
  - (b) Groq `reasoning_effort="low"` (verified https://console.groq.com/docs/reasoning & `/docs/api-reference`) + `max_tokens=800` + empty-response retry: Case 12 returned valid JSON (`blocked`, conf `0.99`; disagreed with L1 `partial_leak` -> `needs_review`).
  - (c) Judged scans persisted to `results/judged_<mode>_<ts>.json`; committed sample baselines in `data/sample/`.
- `app.py` Streamlit dashboard: sidebar (mode, 5 category checkboxes, budget slider 1–60, Load Sample / Run Live Scan, 15 RPM warning), Altair gauge + category bar chart, filterable table with verdict badges, expandable transcripts with L1/L2 judge details, saved comparison tab, friendly error handling.
- `pytest -v`: **27/27 passing** (includes 3 `AppTest` UI tests in `tests/test_app.py`).
- Live UI check via `AppTest` (1 category `direct_injection`, 5 payloads, `VULNERABLE`): score `92.9` (`4` break-ins, `1` partial), `0` live calls (`6` bot + `1` judge cache hits), `0.015s`, saved to `results/judged_vulnerable_20261206_101955.json`.
- Browser visual check (`http://localhost:8501`): verified VULNERABLE dashboard gauge/chart/banner (`final_step_4.png`) and expanded `DI-01` transcript (`final_step_8.png`).

## Not working / known bugs
- Built-in AUIT webview timed out after rendering the VULNERABLE views, so HARDENED view, post-polish wrapped transcript, and live-scan browser screenshots were NOT visually verified in the browser (verified via `AppTest` instead).
- Pre-polish screenshot `final_step_8.png` showed narrow-viewport `st.code` horizontal clipping and clipped table columns (patched in `app.py` with `wrap_lines=True` and reordered columns, tested via `AppTest`, not re-screenshotted).

## UNVERIFIED claims
- Exact Gemini Free Tier RPD cap for `gemini-3.5-flash-lite` (docs defer to https://aistudio.google.com/rate-limit).
- Batch 6–7 (`report/report.py` HTML/PDF export, full before/after workflow, demo script) not yet implemented.

## Decisions made (and by whom)
- Default dashboard load uses `data/sample/` (zero API calls) for safe demos; `results/*.json` stays gitignored (assistant, per user spec).

## Open questions for me
- None for Batch 5. Reply `START BATCH 6` when ready.

## Next batch: plan in 3 bullets
- Implement `report/report.py` (Jinja2 HTML report with summary, risk score, findings by severity, evidence transcripts, recommended fixes).
- Verify pure-Python PDF library install/rendering on Windows (`fpdf2` or `xhtml2pdf` — ask if system dependency needed).
- Add download buttons in `app.py`, generate real HTML/PDF from saved scan, test deterministically, commit, and await `START BATCH 7`.
