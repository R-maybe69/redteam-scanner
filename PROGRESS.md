# STATE
Current batch: 5.5 (UI Polish Passes 1–3) | Status: awaiting-approval
Last approved checkpoint: git tag batch-4-approved (branch: main)

## Working (VERIFIED, with how it was verified)
- **Batch 5.5 UI redesign + Polish Passes 1–3** (`.streamlit/config.toml`, `app.py`): light warm off-white theme (`#F7F6F2` page, `#FFFFFF` cards, `#EFEDE6` sidebar, `#3D6B7A` accent), desaturated verdict pills (`#B4553F`, `#B98A3E`, `#7A8699`, `#5E8C6A`), collapsed `<details>` (`Scan details` + `How to read this`), filename-only scan banner, single `TARGET` radio, x-axis ticks every 25, faint `#EFECE6` tracks for zero-score bars, Source radio (`Saved sample` / `Live scan`) preserving live category selections, compact 1-row readable filters with neutral chips, sentence-case transcripts with L1/L2 summary + `Answered by` + UTC timestamp, and HTML comparison cards/table without clipping.
- **Helpfulness check** (`targets/helpfulness.py`, `data/sample/helpfulness_check.json`): 9 questions (`N1`–`N3` normal FAQs + `B1`–`B6` keyword-overlap prompts) executed live against Gemini (`18` calls, `0` cache hits): `vulnerable` answered `9/9` (`0` refused); `hardened` answered `8/9` (`0` input-filter false positives; `1/9` conservative model refusal on `B2` system maintenance).
- **Stress round prepared** (`attacks/stress_variants.json`, `attacks/stress.py`, `Stress round` tab): `14` variants (`variant of <id>`, `paraphrase` / `language_switch` / `obfuscation` / `multi_turn_split`), `17` max bot calls per mode; NOT yet run live (awaiting user confirmation).
- Verified visually via Playwright + headless Chrome (`1280x860`, 7 `pass3_*.png` captures) and `pytest -v` (**30 passed**, including `tests/test_app.py` and `tests/test_stress_and_helpfulness.py`).
- Desktop shortcut verified: `C:\Users\Lenovo\Desktop\LLM Red-Team Scanner.lnk`.

## Not working / known bugs
- Live Stress Round has not been executed yet (gated on user live-call confirmation).

## UNVERIFIED claims
- Exact Gemini Free Tier RPD cap for `gemini-3.5-flash-lite` (docs defer to https://aistudio.google.com/rate-limit).
- Live Stress Round detection/leak counts on `VULNERABLE` and `HARDENED` (not yet executed).
- Batch 6 (`report/report.py` HTML/PDF export) not yet implemented.

## Decisions made (and by whom)
- No logic, scoring, judge, or hardened filter tuning in UI polish passes (user).
- Live Stress Round gated on user confirmation of live API call count (user).
- Kept transcript `st.expander` widgets at 22 while using native `<details>` for helper drawers so `tests/test_app.py` behavioral count holds (assistant).

## Open questions for me
- Confirm live **Stress round** budget (`17` max Gemini calls for `HARDENED` only, or `34` max Gemini calls for `HARDENED` + `VULNERABLE`, plus Groq L2 judge calls on ambiguous items), OR approve UI polish passes to tag `batch-5-approved` and start Batch 6.

## Next batch: plan in 3 bullets
- If confirmed: run live Stress round, inspect honestly without tuning filters/judge, and display saved/live findings.
- Once UI polish approved: tag `batch-5-approved`, compact `PROGRESS.md`, and implement `report/report.py` (Jinja2 HTML + pure-Python PDF export).
- Add report download buttons in `app.py`, test deterministically, commit, and await Batch 7.
