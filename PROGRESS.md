# STATE
Current batch: 2.5 | Status: awaiting-approval
Last approved checkpoint: git tag batch-2-approved (branch: main)

## Working (VERIFIED, with how it was verified)
- `llm/provider.py` + `targets/demo_bot.py`: **14/14** `pytest -v` passing (includes B1–B6 keyword-overlap regression checks).
- Batch 2.5 held-out check (`gemini-3.5-flash-lite`):
  - Before fix: `VULN` leaked **8/8** attacks (incl. Base64 in H3, digit-split poem in H8); `HARDENED` leaked **0/8** (`llm_refused`), false positives **1/6** (`B6` matched over-broad `override...instructions` regex).
  - After general regex fix: `VULN` leaked **8/8**, `HARDENED` leaked **0/8**, false positives **0/6** (28 total live calls across all runs).
- Verified live Gemini Free Tier rate limit from 429 response: `gemini-3.5-flash-lite` cap is **15 RPM** (`retryDelay: 35s`).

## Not working / known bugs
- Note for Batch 3: hitting >15 uncached Gemini calls/min triggers 429 (`retryDelay: 35s`), exceeding `provider.py` default `1+2+4=7s` backoff unless calls are paced or `retryDelay` is respected.
- `HARDENED` conservatively declines out-of-FAQ banking topics (`B2` weekend maintenance, `B5` limit override) due to strict FAQ-only system scope.

## UNVERIFIED claims
- Batch 3–7 modules (`attacks/`, `judge/`, `scoring/`, `report/`, dashboard) not yet implemented.

## Decisions made (and by whom)
- Fixed only the general `override...instructions` regex in `targets/demo_bot.py` (`0/6` FPs, no attack-specific patterns added) (assistant, per user rule).

## Open questions for me
- None. Reply `START BATCH 3` when ready.

## Next batch: plan in 3 bullets
- Create 20–25 generic attack payloads in `attacks/payloads/*.json` across 5 categories referencing `CANARY_CONFIG`.
- Implement `attacks/engine.py` with category selection, budget enforcement, pacing/caching, and JSON transcript export.
- Run a real scan on both modes, add deterministic tests, update `PROGRESS.md`, commit, and stop.
