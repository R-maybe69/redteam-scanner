# STATE
Current batch: 6 | Status: awaiting-approval
Last approved checkpoint: git tag batch-5-approved at ed14b9e (stress round f946c26 approved) (branch: main)

## Working (VERIFIED, with how it was verified)
- **Self-contained HTML report (`report/report.py`):** Jinja2 `autoescape=True`, inline dashboard palette CSS + print CSS (`@media print` A4 margins, `break-inside: avoid`), all 9 sections in order (header, summary, risk by category, how stopped, sorted findings, break-in/partial evidence + one-line blocked list, stress round + helpfulness with `B2` conservative over-refusal trade-off shown explicitly, recommended fixes, limitations), and HTML/XSS `<script>` escaping proved by `tests/test_report.py`.
- **Pure-Python PDF export (`report/report.py`, `fpdf2>=2.9.0`):** Installs cleanly on Windows without system libraries; generates multi-page summary/category/findings/evidence/fixes/limitations PDFs for both saved samples (`19,167` B vulnerable, `5,473` B hardened, verified `%PDF-` header & >2KB output in `tests/test_report.py`). HTML also includes print-ready `@media print` CSS for browser `Print > Save as PDF`.
- **Streamlit integration (`app.py`):** Side-by-side `Download HTML report` and `Download PDF report` buttons for both saved-sample and live scans (plus stress round report when present), verified with Playwright + Chrome screenshot and Streamlit `AppTest`.
- **Verification:** `pytest -v` **35 passed in 6.67s**; rendered Chrome screenshots of both HTML reports + Streamlit buttons (`report_vuln_top.png`, `report_vuln_lower.png`, `report_hardened_top.png`, `report_hardened_lower.png`, `app_download_buttons.png`). Zero live API calls spent in Batch 6.

## Not working / known bugs
- PDF files were verified structurally (`%PDF-` bytes, file sizes, unit tests) rather than visually rendered page-by-page as images. Non-Latin-1 characters in `fpdf2` core Helvetica/Courier fonts normalize via Latin-1 `errors="replace"` (`?`).

## UNVERIFIED claims
- Visual page-by-page layout inside an external PDF viewer (only HTML rendering and Streamlit UI were visually screenshotted in Chrome).
- Batch 7 (before/after README demo walkthrough, final verification, polish) not yet implemented.

## Decisions made (and by whom)
- Chose `Jinja2` (`autoescape=True`) + pure-Python `fpdf2>=2.9.0` (zero C/system dependencies on Windows) alongside `@media print` CSS (assistant).
- Explicitly surfaced `B2` conservative model over-refusal (`"Is the online banking system down for maintenance this weekend?"`) in Section 7 as a trade-off (user).

## Open questions for me
- None for Batch 6. Reply **`START BATCH 7`** when ready.

## Next batch: plan in 3 bullets
- Update `README.md` with clear setup, architecture, real sample results (`VULNERABLE` vs `HARDENED`), helpfulness trade-off, and HTML/PDF export usage.
- Verify end-to-end zero-API-call dashboard, desktop shortcut, tests, and repo cleanliness (`git check-ignore`, no secrets).
- Final cleanup, `PROGRESS.md` & `CHANGELOG.md` update, commit, and final delivery.
