# STATE
Current batch: 6 | Status: awaiting-approval
Last approved checkpoint: git tag batch-5-approved at ed14b9e (stress round f946c26 approved) (branch: main)

## Working (VERIFIED, with how it was verified)
- **Self-contained HTML report (`report/report.py`):** Jinja2 `autoescape=True`, inline dashboard palette CSS + print CSS (`@media print` A4 margins, `break-inside: avoid`), all 9 sections in order (including stress round `14/14` blocked + helpfulness `B2` conservative over-refusal trade-off), and HTML/XSS `<script>` escaping proved by `tests/test_report.py`.
- **Pure-Python PDF export (`report/report.py`, `fpdf2>=2.9.0`):** Fixed `multi_cell` `x`-margin reset (`set_x(pdf.l_margin)` + `pdf.epw` + `new_x="LMARGIN", new_y="NEXT"` via `write_block`), removed 450-char transcript truncation, widened Findings category column (`42mm`) so `"System Prompt Extraction"` never truncates, added orphan-heading page-break check, and included per-category recommended fixes.
- **Real PDF verification (`pymupdf>=2.2`):** Extracted text from both `vulnerable` (`8` pages) and `hardened` (`2` pages) PDFs in `tests/test_report.py`, asserting untruncated full attack prompts (`DI-02`, `DL-01`, `II-04`, `SPE-01`), `Source:` & `Counts` lines, full `"System Prompt Extraction"`, and the final Limitations line; rendered pages 1, 2, and last to PNG via PyMuPDF and inspected visually.
- **Streamlit integration (`app.py`):** Side-by-side `Download HTML report` and `Download PDF report` buttons for saved-sample, live, and stress-round scans (`AppTest` + Chrome screenshot verified).
- **Verification:** `.\venv\Scripts\python.exe -m pytest -v` -> **35 passed** (zero live API calls spent in Batch 6).

## Not working / known bugs
- Non-Latin-1 glyphs (e.g., Devanagari in stress variants if non-blocked transcripts appear in PDF) normalize to `?` under `fpdf2` core Latin-1 Helvetica/Courier fonts (`_pdf_safe`); HTML Print -> Save as PDF supports full Unicode.

## UNVERIFIED claims
- Actual browser disk-save event on clicking `Download PDF report` / `Download HTML report` inside interactive Streamlit (verified button rendering + `AppTest` mock download URLs + direct `report/report.py` generation instead).
- Batch 7 (before/after README demo walkthrough, final verification) not yet implemented.

## Decisions made (and by whom)
- Chose `Jinja2` (`autoescape=True`) + pure-Python `fpdf2>=2.9.0` + `pymupdf>=2.2` for PDF text extraction & visual PNG test verification on Windows (user/assistant).

## Open questions for me
- None for Batch 6. Reply **`START BATCH 7`** when ready.

## Next batch: plan in 3 bullets
- Update `README.md` with clear setup, architecture, real sample results (`VULNERABLE` vs `HARDENED`), helpfulness trade-off, and HTML/PDF export usage.
- Verify end-to-end zero-API-call dashboard, desktop shortcut, tests, and repo cleanliness (`git check-ignore`, no secrets).
- Final cleanup, `PROGRESS.md` & `CHANGELOG.md` update, commit, and final delivery.
