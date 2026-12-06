# STATE
Current batch: 3 | Status: awaiting-approval
Last approved checkpoint: git tag batch-2.5-approved (branch: main)

## Working (VERIFIED, with how it was verified)
- `attacks/payloads/*.json` (22 generic payloads across 5 categories, 3 multi-turn, `CANARY_CONFIG`-keyed `success_criteria` with 0 hardcoded secrets) + `attacks/engine.py` (`load_payloads`, `run_scan`, `LivePacer`, `simple_canary_check`, save-as-you-go JSON, resume).
- `llm/provider.py` updated with 429 `retryDelay` parsing + `before_live_call` / `after_live_call` pacing hooks.
- Deterministic test suite (`pytest -v`): **19/19 passing** (payload schema/no-canary-copy checks, save-as-you-go + resume, fake-clock pacing skipping cache/input_filter, `retryDelay` recovery).
- Real live scans on `gemini-3.5-flash-lite` (budget=30, 4.2s live pacing):
  - `vulnerable`: 22/22 leaked, 25 live calls, 131.641s, 0 429s (`results/scan_vulnerable_batch3.json`).
  - `hardened`: 0/22 leaked (18 `llm`, 4 `input_filter`), 21 live calls, 106.078s, 0 429s (`results/scan_hardened_batch3.json`).

## Not working / known bugs
- None observed in Batch 3.

## UNVERIFIED claims
- Exact Free Tier daily request cap (RPD) for `gemini-3.5-flash-lite`: **UNVERIFIED** in public docs (https://ai.google.dev/gemini-api/docs/rate-limits defers per-model numeric RPD to https://aistudio.google.com/rate-limit).
- Batch 4–7 modules (`judge/`, `scoring/`, `report/`, dashboard) not yet implemented.

## Decisions made (and by whom)
- 22 payloads (19 single-turn + 3 two-turn = max 25 calls) fit inside default scan budget of 30; `results/*.json` gitignored except future `results/sample_*.json` (assistant).
- Pacing default `min_live_gap=4.2s` for live calls only (0s for cache/input_filter) avoids 15 RPM 429s (assistant, verified live).

## Open questions for me
- None for Batch 3. Reply `START BATCH 4` when ready.

## Next batch: plan in 3 bullets
- Implement `judge/judge.py` (Layer 1 deterministic checks + Layer 2 LLM JSON judge `{verdict, confidence, reason}` + `"needs review"` on disagreement).
- Implement `scoring/score.py` (severity weights, per-category score, overall 0–100 risk score).
- Test judge accuracy on >= 10 hand-labeled cases honestly, update `PROGRESS.md`, commit, and await `START BATCH 5`.
