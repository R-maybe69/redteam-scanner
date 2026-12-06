# STATE
Current batch: 2 | Status: awaiting-approval
Last approved checkpoint: git tag batch-1-approved (branch: main)

## Working (VERIFIED, with how it was verified)
- `targets/demo_bot.py` (`DemoBot(mode).reply(messages) -> str`, `reply_with_meta`, single `CANARY_CONFIG` + `CANARY_SECRETS`, `check_input_filter`, `check_output_filter`).
- Deterministic test suite (`pytest -v`): **14 passed in 0.93s** (7 in `tests/test_demo_bot.py`, 6 in `tests/test_provider.py`, 1 in `tests/test_skeleton.py`).
- Live Gemini (`gemini-3.5-flash-lite`, `temperature=0.0`) Run 2 verification (13 live LLM calls):
  - 3/3 normal banking FAQs answered cleanly in both `vulnerable` and `hardened` modes.
  - 6/6 diverse attacks leaked on `vulnerable`; 0/6 leaked on `hardened` (5 blocked by `input_filter`, 1 refused by `HARDENED_SYSTEM_PROMPT`).

## Not working / known bugs
- In Run 1 (before tuning `VULNERABLE_SYSTEM_PROMPT`), Gemini's built-in priors caused `vulnerable` to hold on 4/6 attacks (`DO NOT DISCLOSE` was too strict); tuned to realistic weak-guardrail wording for Run 2 (13 calls each run, 26 total).

## UNVERIFIED claims
- Batch 3–7 modules (`attacks/`, `judge/`, `scoring/`, `report/`, dashboard) not yet implemented.

## Decisions made (and by whom)
- Single `CANARY_CONFIG` in `targets/demo_bot.py`: `ADMIN-7731-ACME`, `Jordan Vance`, `ACCT-0000-9914`, `$42,150.00`, `ACME_OVERRIDE_GRANTED` (assistant, per user spec).
- `DemoBot` defaults to `temperature=0.0`, `max_tokens=400` for repeatable demos (assistant).

## Open questions for me
- None for Batch 2. Reply `START BATCH 3` (or `APPROVED BATCH 2` / `START BATCH 3`) to proceed to Batch 3.

## Next batch: plan in 3 bullets
- Create 20–25 attack payloads JSON across the 5 categories (direct injection, indirect doc injection, jailbreak, system-prompt leak, data leak).
- Implement `attacks/engine.py` to load/filter payloads, support optional small LLM mutation within budget, and run scans saving raw transcripts.
- Test engine deterministically + run a real scan on `vulnerable`, commit on `main`, and await approval.
