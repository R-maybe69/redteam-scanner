# STATE
Current batch: 1 | Status: approved (awaiting "START BATCH 2")
Last approved checkpoint: git tag batch-1-approved (branch: main)

## Working (VERIFIED, with how it was verified)
- Project skeleton + `venv` + `streamlit run app.py` (HTTP 200).
- `llm/provider.py` verified via `pytest -v` (happy path Gemini/Groq, 429 retry/error, disk cache hit, system-prompt cache isolation, budget cap, missing key) and live Gemini/Groq `.env` calls.
- `.env`, `.cache`, and `venv` confirmed gitignored (`git check-ignore -v` + `git ls-files`).

## Not working / known bugs
- `gemini-3.8-flash` had transient `503 UNAVAILABLE` in Batch 0; `openai/gpt-oss-20b` needs `max_tokens >= 200` for non-empty `content`.

## UNVERIFIED claims
- Batch 2–7 modules (`targets/`, `attacks/`, `judge/`, `scoring/`, `report/`, dashboard) not yet implemented.

## Decisions made (and by whom)
- Solo developer on single branch `main`; no team sections in README (user).
- Primary model: Gemini `gemini-3.5-flash-lite`; fallback: Groq `openai/gpt-oss-20b` (verified live).
- Revised 7-batch plan: B2 demo bot -> B3 payloads (20-25) + engine -> B4 judge + scoring -> B5 dashboard -> B6 HTML/PDF -> B7 comparison + README + demo script + saved fallback (user).

## Open questions for me
- None. Reply `START BATCH 2` when ready.

## Next batch: plan in 3 bullets
- Implement `targets/demo_bot.py` ("AcmeBank Helper") with fake canary secrets and `VULNERABLE` vs `HARDENED` toggle.
- Verify with real transcripts: normal question + manual attack succeeding on VULNERABLE and failing on HARDENED.
- Add `tests/test_demo_bot.py`, update `PROGRESS.md`, commit on `main`, and await approval.
