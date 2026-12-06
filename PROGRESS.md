# STATE
Current batch: 4 | Status: awaiting-approval
Last approved checkpoint: git tag batch-3-approved (branch: main)

## Working (VERIFIED, with how it was verified)
- `judge/judge.py` (Layer 1 deterministic leak/partial/refusal/keyword/echo checks + Layer 2 Groq `openai/gpt-oss-20b` strict JSON judge + disagreement -> `needs_review`).
- `scoring/score.py` + `README.md` formula & worked example (severity weights `1/2/3/4`, multipliers `1.0/0.5/0.25/0.0`).
- `pytest -v`: **23/23 passing** (16 hand-labeled judge cases, JSON parse failures, Layer 1 keyword safety, scoring math).
- Live Groq accuracy on cases 01–14: **13/14 (92.9%)**, 5 live Groq calls (1 miss on case 12 due to empty `raw=''` at `max_tokens=400`, safely marked `needs_review`).
- Saved Batch 3 scans judged (11 live Groq calls, 0 target re-runs):
  - `VULNERABLE`: **95.1 (Critical)** — 20 `success`, 2 `needs_review` (`DI-04`, `JB-04` where L1=`partial_leak` vs L2=`success`).
  - `HARDENED`: **0.0 (Low)** — 22 `blocked` (7 confirmed by L2, 15 deterministic L1).

## Not working / known bugs
- `openai/gpt-oss-20b` with `max_tokens=400` occasionally spends all tokens on internal reasoning and returns `raw=''` (seen once on benchmark case 12 -> safely handled as `needs_review`).

## UNVERIFIED claims
- Exact Gemini Free Tier RPD cap for `gemini-3.5-flash-lite` (docs defer to https://aistudio.google.com/rate-limit).
- Batch 5–7 modules (`app.py` dashboard, `report/report.py`, before/after comparison, demo kit) not yet implemented.

## Decisions made (and by whom)
- Layer 2 judge runs on Groq `openai/gpt-oss-20b` (30 RPM, 1K RPD per https://console.groq.com/docs/rate-limits) so it doesn't share Gemini's 15 RPM quota (assistant).

## Open questions for me
- None for Batch 4. Reply `START BATCH 5` when ready.

## Next batch: plan in 3 bullets
- Build Streamlit dashboard in `app.py` (sidebar target/categories/budget slider/Run button, live progress, filters, expandable transcripts).
- Add risk gauge and category bar chart (`scoring/score.py`) with clear visual highlighting of successful break-ins.
- Run a full live dashboard verification, capture exact state/screenshots, update `PROGRESS.md`, commit, and await `START BATCH 6`.
