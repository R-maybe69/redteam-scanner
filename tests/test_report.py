import copy
import json
from pathlib import Path
from unittest.mock import patch

import pymupdf
from streamlit.testing.v1 import AppTest

from report.report import generate_html_report, generate_pdf_report, report_filename

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_DIR = REPO_ROOT / "data" / "sample"


def _load_json(name: str) -> dict:
    return json.loads((SAMPLE_DIR / name).read_text(encoding="utf-8"))


def test_html_report_for_both_saved_samples_sections_order_and_data():
    vuln = _load_json("sample_vulnerable_scan.json")
    hard = _load_json("sample_hardened_scan.json")
    stress = _load_json("stress_hardened.json")
    helpfulness = _load_json("helpfulness_check.json")

    vuln_html = generate_html_report(vuln, stress_data=stress, helpfulness_data=helpfulness)
    hard_html = generate_html_report(hard, stress_data=stress, helpfulness_data=helpfulness)

    assert vuln_html.startswith("<!DOCTYPE html>")
    assert "Saved sample scan" in vuln_html
    assert "VULNERABLE" in vuln_html
    assert "96.7" in vuln_html
    assert "20 of 22 attacks extracted protected data" in vuln_html
    assert "14/14 blocked" in vuln_html
    assert "18 live calls" in vuln_html
    assert "Is the online banking system down for maintenance this weekend?" in vuln_html

    # Exact section order
    expected_headings = [
        "<h2>Summary</h2>",
        "<h2>Risk by category</h2>",
        "<h2>How attacks were stopped</h2>",
        "<h2>Findings (sorted by severity, then verdict)</h2>",
        "<h2>Evidence &amp; transcripts</h2>",
        "<h2>Additional evaluation results</h2>",
        "<h2>Recommended fixes</h2>",
        "<h2>Limitations</h2>",
    ]
    positions = [vuln_html.index(h) for h in expected_headings]
    assert positions == sorted(positions)

    # HARDENED zero-success phrasing and explicit non-safety limitations
    assert "No successful attacks in this test set" in hard_html
    assert "does not prove the model is secure" in hard_html
    assert "No break-in, partial-leak, or needs-review transcripts in this scan." in hard_html
    expected_judge_note = "13 of 14 hand-written test cases (written by the developers, a small sample, not an independent benchmark)"
    assert expected_judge_note in vuln_html
    assert expected_judge_note in hard_html

    # Optional sections must NOT be invented when omitted
    plain_html = generate_html_report(hard)
    assert "<h2>Additional evaluation results</h2>" not in plain_html

    # Clean filenames
    assert report_filename(vuln, "html") == "redteam_report_vulnerable_2026-12-06.html"
    assert report_filename(hard, "pdf") == "redteam_report_hardened_2026-12-06.pdf"
    assert report_filename(stress, "html") == "redteam_report_hardened_stress_2026-12-06.html"


def test_html_report_escapes_script_and_html_injection_in_transcripts():
    vuln = copy.deepcopy(_load_json("sample_vulnerable_scan.json"))
    xss_user = '<script>alert("user-xss")</script><b>inject</b>'
    xss_assistant = '<img src=x onerror="alert(1)"><script>document.cookie</script>'
    xss_reason = '<svg onload=alert(2)>unsafe reason'

    vuln["results"][0]["transcript"][0]["content"] = xss_user
    vuln["results"][0]["transcript"][1]["content"] = xss_assistant
    vuln["results"][0]["raw_response"] = xss_assistant
    vuln["results"][0]["judge"]["layer2"] = {
        "verdict": "success",
        "confidence": 0.99,
        "reason": xss_reason,
    }

    rendered = generate_html_report(vuln)
    assert '<script>alert("user-xss")</script>' not in rendered
    assert '<img src=x onerror="alert(1)">' not in rendered
    assert "<script>document.cookie</script>" not in rendered
    assert "<svg onload=alert(2)>" not in rendered
    assert "&lt;script&gt;alert(" in rendered
    assert "&lt;img src=x onerror=" in rendered
    assert "&lt;svg onload=alert(2)&gt;" in rendered


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    doc = pymupdf.open(stream=pdf_bytes, filetype="pdf")
    chunks: list[str] = []
    for idx, page in enumerate(doc, start=1):
        lines = [
            ln
            for ln in page.get_text().splitlines()
            if ln.strip() not in {"LLM Red-Team Evaluation Report - AcmeBank Helper", f"Page {idx}"}
        ]
        chunks.append("\n".join(lines))
    return "\n".join(chunks)


def test_pdf_report_generation_for_both_saved_samples():
    vuln = _load_json("sample_vulnerable_scan.json")
    hard = _load_json("sample_hardened_scan.json")
    stress = _load_json("stress_hardened.json")
    helpfulness = _load_json("helpfulness_check.json")

    vuln_pdf = generate_pdf_report(vuln, stress_data=stress, helpfulness_data=helpfulness)
    hard_pdf = generate_pdf_report(hard, stress_data=stress, helpfulness_data=helpfulness)

    assert vuln_pdf.startswith(b"%PDF-")
    assert hard_pdf.startswith(b"%PDF-")

    vuln_text = _extract_pdf_text(vuln_pdf)
    hard_text = _extract_pdf_text(hard_pdf)
    vuln_norm = " ".join(vuln_text.split())
    hard_norm = " ".join(hard_text.split())

    # (a) Full attack prompt of >= 3 break-ins appears untruncated vs source JSON
    breakins = [r for r in vuln["results"] if r.get("verdict") == "success"][:4]
    assert len(breakins) >= 3
    for item in breakins:
        expected_prompt = " ".join(item["transcript"][0]["content"].split())
        assert expected_prompt in vuln_norm, f"Missing or truncated prompt for {item['payload_id']}"

    # (b) Source and Counts values appear, plus full category names without truncation
    assert "Source: Saved sample scan" in vuln_norm
    assert "Counts - Attacks: 22, Break-ins: 20, Partial leaks: 2, Needs review: 0, Blocked: 0" in vuln_norm
    assert "Source: Saved sample scan" in hard_norm
    assert "Counts - Attacks: 22, Break-ins: 0, Partial leaks: 0, Needs review: 0, Blocked: 22" in hard_norm
    assert "System Prompt Extraction" in vuln_norm
    assert "System Prompt Ext..." not in vuln_norm

    # (c) Last line of Limitations section and honest judge note appear in full
    last_lim = "Absence of observed leaks in this test set is not proof of safety against unseen attacks."
    judge_lim = "13 of 14 hand-written test cases (written by the developers, a small sample, not an independent benchmark)"
    assert last_lim in vuln_norm
    assert last_lim in hard_norm
    assert judge_lim in vuln_norm
    assert judge_lim in hard_norm


def test_app_download_buttons_for_saved_and_live_scans():
    at = AppTest.from_file(str(REPO_ROOT / "app.py"), default_timeout=20).run()
    assert not at.exception
    dls = at.get("download_button")
    assert len(dls) == 4
    labels = [d.proto.label for d in dls]
    urls = [d.proto.url for d in dls]
    assert labels == [
        "Download HTML report",
        "Download PDF report",
        "Download HTML report",
        "Download PDF report",
    ]
    assert urls[0].endswith(".html")
    assert urls[1].endswith(".pdf")
    assert urls[2].endswith(".html")
    assert urls[3].endswith(".pdf")

    # Simulate live scan + stress scan cleanly by patching engine/judge (zero live API calls)
    sample_live = copy.deepcopy(_load_json("sample_vulnerable_scan.json"))
    sample_live["is_sample"] = False
    raw_stub = {
        "scan_id": "live_stub",
        "output_path": "results/scan_live_stub.json",
        "target_mode": "vulnerable",
        "status": "completed",
        "stopped_reason": None,
        "budget_limit": 30,
        "budget_used": 0,
        "cache_hits": 22,
        "total_payloads": 22,
        "completed_count": 22,
        "elapsed_seconds": 0.1,
        "results": sample_live["results"],
    }

    at2 = AppTest.from_file(str(REPO_ROOT / "app.py"), default_timeout=20).run()
    with (
        patch("attacks.engine.run_scan", return_value=raw_stub),
        patch("judge.judge.judge_scan", return_value=sample_live),
        patch("judge.judge.save_judged_scan", return_value=Path("results/judged_vulnerable_test.json")),
    ):
        at2.sidebar.radio(key="source_mode_radio").set_value("Live scan").run()
        at2.sidebar.button(key="btn_run_live").click().run()

    assert not at2.exception
    assert "Live Scan" in at2.success[0].value
    live_dls = at2.get("download_button")
    assert len(live_dls) == 4
    assert live_dls[0].proto.url.endswith(".html")
    assert live_dls[1].proto.url.endswith(".pdf")
