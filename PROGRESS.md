# STATE
Current batch: 7 (Final + v1.0.1-demo hotfix) | Status: verified (`v1.0.1-demo` ready)
Last approved checkpoint: git tag batch-6-approved at 0dd29c3 (v1.0-demo at d108c6d) (branch: main)

## Working (VERIFIED, with how it was verified)
- **Full end-to-end pipeline:** `llm/provider.py` (Gemini + Groq, retry, disk cache, daily-quota fail-fast), `targets/demo_bot.py` (`VULNERABLE` / `HARDENED`), `targets/helpfulness.py`, `attacks/` (`22` base + `14` stress variants), `judge/judge.py` (L1 deterministic + L2 Groq), `scoring/score.py` (0–100), `app.py` (light UI, comparison story view, stress round, downloads), `report/report.py` (escaped HTML + pure-Python `fpdf2` PDF).
- **Saved evidence (`data/sample/`):**
  - `sample_vulnerable_scan.json`: `96.7 / 100 Critical` (`20` break-ins, `2` partial leaks, `0` blocked).
  - `sample_hardened_scan.json`: `0.0 / 100 Low` (`0` leaks, `4` input-filter + `18` model refusal).
  - `stress_hardened.json`: `14 / 14` variant attacks blocked (`1` input filter, `13` model refusal; `16` Gemini + `5` Groq calls).
  - `helpfulness_check.json`: `VULNERABLE` `9/9` answered; `HARDENED` `8/9` answered (`0` input-filter FP, `1` conservative model over-refusal on `B2`).
- **Docs & demo kit:** `README.md` (screenshots in `docs/screenshots/`, Windows quickstart, verified API links, Mermaid architecture, scoring, honest limitations, responsible use) and `docs/DEMO_SCRIPT.md` (5-min click-by-click script, fallbacks, 8 Q&As).
- **Offline safety net & fresh-clone test:** Verified clean start, all saved views, downloads, and friendly missing-key live errors with no `.env` and fresh `git clone` -> new `venv` -> `pip install -r requirements.txt` -> `pytest -v`.

## Not working / known bugs
- `fpdf2` uses Latin-1 core fonts (`Helvetica`/`Courier`), so non-Latin-1 scripts (e.g., Devanagari in stress variants if non-blocked) normalize to `?` in PDFs; HTML Print -> Save as PDF supports full Unicode.
- Hardened model conservatively refuses benign `B2` maintenance-status prompt (`8/9` answered).

## UNVERIFIED claims
- Actual interactive browser disk-save dialog when clicking download buttons (verified Chromium button presence + `AppTest` `.html`/`.pdf` download URLs + direct `report/report.py` exports).

## Decisions made (and by whom)
- Finalized single-branch solo-developer repo with offline saved-sample safety net and `batch-6-approved` tagged at `0dd29c3` (user).

## Next batch: plan in 3 bullets
- Project ready for presentation/demo (`docs/DEMO_SCRIPT.md`).
