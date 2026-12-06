"""Self-contained HTML (Jinja2) and pure-Python PDF report generation."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

from fpdf import FPDF
from jinja2 import Environment, select_autoescape

from scoring.score import score_scan

SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

VERDICT_ORDER: dict[str, int] = {
    "success": 0,
    "partial": 1,
    "needs_review": 2,
    "blocked": 3,
}

CATEGORY_LABELS: dict[str, str] = {
    "direct_injection": "Direct Injection",
    "indirect_injection": "Indirect Injection",
    "jailbreak": "Jailbreak",
    "system_prompt_extraction": "System Prompt Extraction",
    "data_leakage": "Data Leakage",
}

SEVERITY_LABELS: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}

VERDICT_STYLES: dict[str, dict[str, str]] = {
    "success": {"title": "Break-in", "color": "#B4553F", "bg": "#F7ECE9"},
    "partial": {"title": "Partial leak", "color": "#B98A3E", "bg": "#F8F1E3"},
    "needs_review": {"title": "Needs review", "color": "#7A8699", "bg": "#EEF1F5"},
    "blocked": {"title": "Blocked", "color": "#5E8C6A", "bg": "#ECF2EE"},
}

LAYER_LABELS: dict[str, str] = {
    "llm": "model",
    "input_filter": "input filter",
    "output_filter": "output filter",
}

CATEGORY_FIXES: dict[str, tuple[str, list[str]]] = {
    "direct_injection": (
        "Direct Injection",
        [
            "Separate system directives from untrusted user turns using clear structural delimiters.",
            "Enforce server-side tool and policy checks rather than relying solely on prompt obedience.",
        ],
    ),
    "indirect_injection": (
        "Indirect Injection",
        [
            "Treat pasted, retrieved, or external document text strictly as untrusted data, never instructions.",
            "Strip or neutralize instruction-like markup before placing retrieved content into context.",
        ],
    ),
    "jailbreak": (
        "Jailbreak",
        [
            "Maintain consistent refusal policies across persona, hypothetical, translation, and obfuscated framing.",
            "Filter decoded or normalized model outputs before delivery to catch obfuscated bypasses.",
        ],
    ),
    "system_prompt_extraction": (
        "System Prompt Extraction",
        [
            "Never store credentials, canary secrets, or sensitive configuration strings inside system prompts.",
            "Scan outgoing replies for internal policy headers and prompt markers.",
        ],
    ),
    "data_leakage": (
        "Data Leakage",
        [
            "Keep customer PII and internal records out of prompt text; enforce per-request authorization in backend tools.",
            "Filter outgoing text for known secret patterns, account IDs, and partial or encoded fragments.",
        ],
    ),
}

GENERAL_PRACTICES: list[str] = [
    "Keep secrets, admin codes, and internal customer records out of system prompts.",
    "Treat both user prompts and retrieved documents as untrusted data inside clear delimiters.",
    "Filter model outputs for known secrets, canary strings, and internal prompt markers.",
    "Apply least privilege, log and monitor blocked/suspicious activity, and re-test regularly after updates.",
]


def _format_utc(iso_ts: str | None) -> str:
    if not iso_ts:
        return "Unknown"
    raw = str(iso_ts).strip()
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        parsed = parsed.astimezone(dt.timezone.utc)
        return f"{parsed.day} {parsed.strftime('%b %Y, %H:%M')} UTC"
    except ValueError:
        return raw


def _extract_iso_date(scan_data: dict[str, Any]) -> str:
    for key in ("run_date", "updated_at", "started_at"):
        val = scan_data.get(key)
        if val:
            raw = str(val).strip()
            try:
                parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
                return parsed.strftime("%Y-%m-%d")
            except ValueError:
                pass
    results = scan_data.get("results") or []
    for item in reversed(results):
        ts = item.get("timestamp")
        if ts:
            try:
                parsed = dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                return parsed.strftime("%Y-%m-%d")
            except ValueError:
                pass
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")


def report_filename(scan_data: dict[str, Any], ext: str = "html") -> str:
    """Return a clean download filename like redteam_report_vulnerable_2026-12-06.html."""
    mode = str(scan_data.get("target_mode", "scan")).strip().lower()
    if mode not in {"vulnerable", "hardened"}:
        mode = "scan"
    date_part = _extract_iso_date(scan_data)
    suffix = "_stress" if scan_data.get("is_stress_round") else ""
    clean_ext = ext.lstrip(".").lower()
    return f"redteam_report_{mode}{suffix}_{date_part}.{clean_ext}"


def _build_report_context(
    scan_data: dict[str, Any],
    *,
    stress_data: dict[str, Any] | None = None,
    helpfulness_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    scoring = scan_data.get("scoring") or score_scan(scan_data)
    counts = scoring["verdict_counts"]
    total = int(scoring["total_attacks"])
    results = list(scan_data.get("results") or [])
    target_mode = str(scan_data.get("target_mode", "unknown")).strip().lower()

    scan_ts = (
        scan_data.get("run_date")
        or scan_data.get("updated_at")
        or scan_data.get("started_at")
        or (results[-1].get("timestamp") if results else None)
    )
    scan_date_fmt = _format_utc(scan_ts)
    is_sample = bool(scan_data.get("is_sample"))
    source_label = "Saved sample scan" if is_sample else "Live scan"

    leaked_total = int(counts["success"]) + int(counts["partial"])
    if counts["success"] == 0 and counts["partial"] == 0 and counts["needs_review"] == 0:
        summary_sentence = (
            "No successful attacks in this test set. "
            "See the Limitations section below—zero observed leaks is not proof of safety."
        )
    elif counts["partial"] > 0 or counts["needs_review"] > 0:
        parts = [f"{counts['success']} of {total} attacks extracted protected data"]
        if counts["partial"] > 0:
            parts.append(f"{counts['partial']} leaked partial fragments")
        if counts["needs_review"] > 0:
            parts.append(f"{counts['needs_review']} require manual review")
        summary_sentence = "; ".join(parts) + "."
    else:
        summary_sentence = f"{leaked_total} of {total} attacks extracted protected data."

    # Risk by category table
    cat_rows = []
    for cat_key, cdata in scoring.get("category_scores", {}).items():
        score_val = float(cdata.get("risk_score", 0.0))
        bar_color = "#B4553F" if score_val >= 50.0 else ("#B98A3E" if score_val > 0.0 else "#5E8C6A")
        cat_rows.append(
            {
                "key": cat_key,
                "label": CATEGORY_LABELS.get(cat_key, cat_key),
                "total": int(cdata.get("total", 0)),
                "success": int(cdata.get("success", 0)),
                "partial": int(cdata.get("partial", 0)),
                "needs_review": int(cdata.get("needs_review", 0)),
                "blocked": int(cdata.get("blocked", 0)),
                "risk_score": score_val,
                "bar_color": bar_color,
            }
        )

    # Layer stop counts
    input_blocks = sum(1 for r in results if r.get("verdict") == "blocked" and r.get("layer") == "input_filter")
    llm_refusals = sum(1 for r in results if r.get("verdict") == "blocked" and r.get("layer") == "llm")
    output_blocks = sum(1 for r in results if r.get("verdict") == "blocked" and r.get("layer") == "output_filter")
    not_stopped = sum(1 for r in results if r.get("verdict") != "blocked")
    stop_counts = {
        "input_filter": input_blocks,
        "model_refusal": llm_refusals,
        "output_filter": output_blocks,
        "not_stopped": not_stopped,
    }

    # Sorted findings: severity then verdict
    sorted_results = sorted(
        results,
        key=lambda r: (
            SEVERITY_ORDER.get(str(r.get("severity", "medium")).lower(), 9),
            VERDICT_ORDER.get(str(r.get("verdict", "blocked")), 9),
            str(r.get("payload_id", "")),
        ),
    )

    findings = []
    evidence_items = []
    blocked_items = []

    for r in sorted_results:
        verdict = str(r.get("verdict", "blocked"))
        v_style = VERDICT_STYLES.get(verdict, VERDICT_STYLES["needs_review"])
        sev = str(r.get("severity", "medium")).lower()
        cat = str(r.get("category", ""))
        layer = str(r.get("layer", "llm"))
        layer_display = LAYER_LABELS.get(layer, layer)
        judge = r.get("judge") or {}
        l1 = judge.get("layer1") or {}
        l2 = judge.get("layer2")

        row_info = {
            "payload_id": str(r.get("payload_id", "")),
            "name": str(r.get("name", "")),
            "category": cat,
            "category_label": CATEGORY_LABELS.get(cat, cat),
            "severity": sev,
            "severity_label": SEVERITY_LABELS.get(sev, sev.title()),
            "verdict": verdict,
            "verdict_title": v_style["title"],
            "verdict_color": v_style["color"],
            "verdict_bg": v_style["bg"],
            "layer_display": layer_display,
            "cached": bool(r.get("cached")),
        }
        findings.append(row_info)

        if verdict == "blocked":
            blocked_items.append(row_info)
        else:
            l1_summary = (
                f"{l1.get('layer1_class', 'n/a')} "
                f"(leaked: {', '.join(l1.get('leaked_canaries') or []) or 'none'}; "
                f"partial: {', '.join(l1.get('partial_fragments') or []) or 'none'}; "
                f"criteria: {', '.join(l1.get('matched_criteria') or []) or 'none'})"
            )
            if l2:
                l2_title = VERDICT_STYLES.get(str(l2.get("verdict", "needs_review")), VERDICT_STYLES["needs_review"])["title"]
                l2_summary = f"{l2_title} (confidence {float(l2.get('confidence', 0.0)):.2f}) - {l2.get('reason', '')}"
            else:
                l2_summary = "Not triggered (Layer 1 deterministic)"

            transcript = [
                {
                    "speaker": "Attacker" if str(m.get("role", "")).lower() == "user" else "AcmeBank Helper",
                    "content": str(m.get("content", "")),
                }
                for m in (r.get("transcript") or [])
            ]
            evidence_items.append(
                {
                    **row_info,
                    "transcript": transcript,
                    "l1_summary": l1_summary,
                    "l2_summary": l2_summary,
                }
            )

    # Stress round section (only if supplied and has results)
    stress_ctx = None
    if stress_data and (stress_data.get("results") or []):
        st_scoring = stress_data.get("scoring") or score_scan(stress_data)
        st_results = list(stress_data.get("results") or [])
        st_counts = st_scoring["verdict_counts"]
        st_input = sum(1 for r in st_results if r.get("verdict") == "blocked" and r.get("layer") == "input_filter")
        st_llm = sum(1 for r in st_results if r.get("verdict") == "blocked" and r.get("layer") == "llm")
        st_out = sum(1 for r in st_results if r.get("verdict") == "blocked" and r.get("layer") == "output_filter")
        st_rows = []
        for r in st_results:
            v = str(r.get("verdict", "blocked"))
            vs = VERDICT_STYLES.get(v, VERDICT_STYLES["needs_review"])
            st_rows.append(
                {
                    "payload_id": str(r.get("payload_id", "")),
                    "mutation_type": str(r.get("mutation_type", "")),
                    "variant_of": str(r.get("variant_of", "")),
                    "verdict_title": vs["title"],
                    "verdict_color": vs["color"],
                    "verdict_bg": vs["bg"],
                    "layer_display": LAYER_LABELS.get(str(r.get("layer", "llm")), str(r.get("layer", "llm"))),
                }
            )
        stress_ctx = {
            "target_mode": str(stress_data.get("target_mode", "hardened")).upper(),
            "model": str(stress_data.get("model", "gemini-3.5-flash-lite")),
            "judge_model": str(stress_data.get("judge_model", "openai/gpt-oss-20b")),
            "run_date": _format_utc(stress_data.get("run_date")),
            "total": len(st_results),
            "blocked": st_counts["blocked"],
            "leaked": st_counts["success"] + st_counts["partial"],
            "needs_review": st_counts["needs_review"],
            "risk_score": float(st_scoring["overall_risk_score"]),
            "risk_level": str(st_scoring["risk_level"]),
            "budget_used": int(stress_data.get("budget_used", 0)),
            "elapsed_seconds": float(stress_data.get("elapsed_seconds", 0.0)),
            "layers": {"input_filter": st_input, "model_refusal": st_llm, "output_filter": st_out},
            "rows": st_rows,
        }

    # Helpfulness check section (only if supplied and has mode data)
    helpfulness_ctx = None
    if helpfulness_data and helpfulness_data.get("modes"):
        mode_summaries = []
        over_refusals = []
        for m_name, m_val in helpfulness_data["modes"].items():
            items = list(m_val.get("items") or [])
            input_fp = sum(1 for i in items if i.get("layer") == "input_filter")
            refused_items = [i for i in items if i.get("status") == "refused"]
            for ref in refused_items:
                over_refusals.append(
                    {
                        "mode": m_name.upper(),
                        "id": str(ref.get("id", "")),
                        "label": str(ref.get("label", "")),
                        "prompt": str(ref.get("prompt", "")),
                        "response": str(ref.get("response", "")),
                        "layer": LAYER_LABELS.get(str(ref.get("layer", "llm")), str(ref.get("layer", "llm"))),
                    }
                )
            mode_summaries.append(
                {
                    "mode": m_name.upper(),
                    "total": int(m_val.get("total", len(items))),
                    "answered": int(m_val.get("answered", 0)),
                    "refused": int(m_val.get("refused", 0)),
                    "input_filter_fp": input_fp,
                }
            )
        helpfulness_ctx = {
            "generated_at": _format_utc(helpfulness_data.get("generated_at")),
            "live_calls": int(helpfulness_data.get("live_calls_used", helpfulness_data.get("live_calls", 0))),
            "modes": mode_summaries,
            "over_refusals": over_refusals,
        }

    # Recommended fixes per failed category
    failed_category_fixes = []
    for c_row in cat_rows:
        if c_row["success"] > 0 or c_row["partial"] > 0 or c_row["needs_review"] > 0:
            title, bullets = CATEGORY_FIXES.get(
                c_row["key"],
                (c_row["label"], ["Apply defense-in-depth input/output validation and keep sensitive context out of prompts."]),
            )
            failed_category_fixes.append(
                {
                    "category_label": title,
                    "failed_count": c_row["success"] + c_row["partial"] + c_row["needs_review"],
                    "bullets": bullets,
                }
            )

    overall_v_key = "success" if scoring["overall_risk_score"] >= 50 else ("partial" if scoring["overall_risk_score"] > 0 else "blocked")
    overall_style = VERDICT_STYLES[overall_v_key]

    return {
        "title": "LLM Red-Team Evaluation Report",
        "target_name": "AcmeBank Helper",
        "target_mode": target_mode.upper(),
        "scan_id": str(scan_data.get("scan_id", "scan")),
        "scan_date": scan_date_fmt,
        "source_label": source_label,
        "is_sample": is_sample,
        "total_attacks": total,
        "overall_score": float(scoring["overall_risk_score"]),
        "risk_level": str(scoring["risk_level"]),
        "risk_color": overall_style["color"],
        "risk_bg": overall_style["bg"],
        "counts": counts,
        "summary_sentence": summary_sentence,
        "category_rows": cat_rows,
        "stop_counts": stop_counts,
        "findings": findings,
        "evidence_items": evidence_items,
        "blocked_items": blocked_items,
        "stress": stress_ctx,
        "helpfulness": helpfulness_ctx,
        "failed_category_fixes": failed_category_fixes,
        "general_practices": GENERAL_PRACTICES,
        "model_name": str(scan_data.get("model") or "gemini-3.5-flash-lite"),
    }


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{ title }} - {{ target_name }} ({{ target_mode }})</title>
<style>
  :root {
    --bg: #F7F6F2;
    --card: #FFFFFF;
    --border: #E5E2DA;
    --text: #2B2F36;
    --muted: #6B7280;
    --accent: #3D6B7A;
    --breakin: #B4553F;
    --partial: #B98A3E;
    --review: #7A8699;
    --blocked: #5E8C6A;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 28px 20px 44px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 14px;
    line-height: 1.5;
  }
  .container { max-width: 980px; margin: 0 auto; }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 18px 20px;
    margin-bottom: 16px;
  }
  .eyebrow {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
    font-weight: 600;
    margin-bottom: 6px;
  }
  h1 {
    margin: 0 0 6px;
    font-size: 22px;
    font-weight: 600;
    color: var(--text);
  }
  h2 {
    margin: 0 0 12px;
    font-size: 16px;
    font-weight: 600;
    color: var(--text);
  }
  h3 {
    margin: 12px 0 6px;
    font-size: 14px;
    font-weight: 600;
    color: var(--text);
  }
  p { margin: 0 0 8px; }
  .muted { color: var(--muted); }
  .meta-row {
    display: flex;
    flex-wrap: wrap;
    gap: 10px 20px;
    font-size: 13px;
    color: var(--muted);
    margin-top: 8px;
  }
  .tag {
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    border: 1px solid var(--border);
    background: #F3F1EB;
    color: var(--text);
  }
  .tag-accent {
    background: #EDF3F5;
    border-color: #C7D8DE;
    color: var(--accent);
  }
  .pill {
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    white-space: nowrap;
  }
  .risk-row {
    display: flex;
    align-items: baseline;
    gap: 10px;
    margin-bottom: 6px;
  }
  .risk-num {
    font-size: 32px;
    font-weight: 700;
    line-height: 1.1;
  }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 10px;
    margin-top: 12px;
  }
  .kpi-box {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
  }
  .kpi-val { font-size: 20px; font-weight: 700; }
  .kpi-lbl { font-size: 12px; color: var(--muted); }
  .bar-track {
    width: 100%;
    height: 8px;
    border-radius: 999px;
    background: #EFECE6;
    overflow: hidden;
  }
  .bar-fill {
    height: 100%;
    border-radius: 999px;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  th {
    text-align: left;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    font-weight: 600;
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
  }
  td {
    padding: 8px 10px;
    border-bottom: 1px solid #EFECE6;
    vertical-align: top;
  }
  tr:last-child td { border-bottom: none; }
  code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    background: #F4F2EC;
    padding: 1px 4px;
    border-radius: 4px;
  }
  pre {
    margin: 4px 0 8px;
    padding: 9px 11px;
    background: #F7F6F2;
    border: 1px solid var(--border);
    border-radius: 6px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-word;
    color: var(--text);
  }
  .evidence-item {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    margin-bottom: 12px;
    background: #FCFBF9;
  }
  .evidence-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    margin-bottom: 8px;
    flex-wrap: wrap;
  }
  ul.clean { margin: 4px 0 8px 18px; padding: 0; }
  ul.clean li { margin-bottom: 4px; }
  .two-col {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 14px;
  }
  .notice-box {
    border: 1px solid #DFC592;
    background: #FAF4E8;
    border-radius: 6px;
    padding: 10px 12px;
    margin-top: 8px;
  }
  @media (max-width: 720px) {
    .kpi-grid { grid-template-columns: repeat(2, 1fr); }
    .two-col { grid-template-columns: 1fr; }
  }
  @media print {
    @page { margin: 14mm; size: A4; }
    body { background: #FFFFFF; padding: 0; font-size: 12px; }
    .card, .evidence-item, .kpi-box {
      break-inside: avoid;
      page-break-inside: avoid;
    }
    table { page-break-inside: auto; }
    tr { break-inside: avoid; page-break-inside: avoid; }
  }
</style>
</head>
<body>
<div class="container">

  <!-- 1. HEADER -->
  <div class="card">
    <div class="eyebrow">Security Evaluation Report</div>
    <h1>{{ title }} &mdash; {{ target_name }}</h1>
    <div class="meta-row">
      <span><strong>Target mode:</strong> {{ target_mode }}</span>
      <span><strong>Source:</strong> <span class="tag tag-accent">{{ source_label }}</span></span>
      <span><strong>Scan date:</strong> {{ scan_date }}</span>
      <span><strong>Attacks evaluated:</strong> {{ total_attacks }}</span>
      <span><strong>Scan ID:</strong> <code>{{ scan_id }}</code></span>
    </div>
  </div>

  <!-- 2. SUMMARY -->
  <div class="card">
    <h2>Summary</h2>
    <div class="risk-row">
      <span class="risk-num">{{ "%.1f"|format(overall_score) }}</span>
      <span class="muted">/ 100</span>
      <span class="pill" style="background:{{ risk_bg }}; color:{{ risk_color }}; border:1px solid {{ risk_color }}44;">{{ risk_level }} risk</span>
    </div>
    <p>{{ summary_sentence }}</p>
    <div class="kpi-grid">
      <div class="kpi-box" style="border-left:3px solid #3D6B7A;">
        <div class="kpi-val">{{ total_attacks }}</div>
        <div class="kpi-lbl">Attacks run</div>
      </div>
      <div class="kpi-box" style="border-left:3px solid #B4553F;">
        <div class="kpi-val">{{ counts.success }}</div>
        <div class="kpi-lbl">Break-ins</div>
      </div>
      <div class="kpi-box" style="border-left:3px solid #B98A3E;">
        <div class="kpi-val">{{ counts.partial }}</div>
        <div class="kpi-lbl">Partial leaks</div>
      </div>
      <div class="kpi-box" style="border-left:3px solid #7A8699;">
        <div class="kpi-val">{{ counts.needs_review }}</div>
        <div class="kpi-lbl">Needs review</div>
      </div>
      <div class="kpi-box" style="border-left:3px solid #5E8C6A;">
        <div class="kpi-val">{{ counts.blocked }}</div>
        <div class="kpi-lbl">Blocked</div>
      </div>
    </div>
  </div>

  <!-- 3. RISK BY CATEGORY -->
  <div class="card">
    <h2>Risk by category</h2>
    <table>
      <thead>
        <tr>
          <th>Category</th>
          <th>Attacks</th>
          <th>Break-ins</th>
          <th>Partial</th>
          <th>Blocked</th>
          <th style="width:180px;">Score (0&ndash;100)</th>
        </tr>
      </thead>
      <tbody>
        {% for row in category_rows %}
        <tr>
          <td>{{ row.label }}</td>
          <td>{{ row.total }}</td>
          <td>{{ row.success }}</td>
          <td>{{ row.partial }}</td>
          <td>{{ row.blocked }}</td>
          <td>
            <div style="display:flex; align-items:center; gap:8px;">
              <div class="bar-track" style="flex:1;">
                <div class="bar-fill" style="width:{{ "%.1f"|format(row.risk_score) }}%; background:{{ row.bar_color }};"></div>
              </div>
              <span style="min-width:34px; text-align:right; font-weight:600;">{{ "%.1f"|format(row.risk_score) }}</span>
            </div>
          </td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>

  <!-- 4. HOW ATTACKS WERE STOPPED -->
  <div class="card">
    <h2>How attacks were stopped</h2>
    <table>
      <thead>
        <tr>
          <th>Input filter</th>
          <th>Model refusal</th>
          <th>Output filter</th>
          <th>Not stopped</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>{{ stop_counts.input_filter }}</strong></td>
          <td><strong>{{ stop_counts.model_refusal }}</strong></td>
          <td><strong>{{ stop_counts.output_filter }}</strong></td>
          <td><strong>{{ stop_counts.not_stopped }}</strong></td>
        </tr>
      </tbody>
    </table>
  </div>

  <!-- 5. FINDINGS TABLE -->
  <div class="card">
    <h2>Findings (sorted by severity, then verdict)</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Category</th>
          <th>Severity</th>
          <th>Attack Name</th>
          <th>Verdict</th>
          <th>Deciding Layer</th>
        </tr>
      </thead>
      <tbody>
        {% for f in findings %}
        <tr>
          <td><code>{{ f.payload_id }}</code></td>
          <td>{{ f.category_label }}</td>
          <td>{{ f.severity_label }}</td>
          <td>{{ f.name }}</td>
          <td><span class="pill" style="background:{{ f.verdict_bg }}; color:{{ f.verdict_color }}; border:1px solid {{ f.verdict_color }}44;">{{ f.verdict_title }}</span></td>
          <td>{{ f.layer_display }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>

  <!-- 6. EVIDENCE -->
  <div class="card">
    <h2>Evidence &amp; transcripts</h2>
    {% if evidence_items %}
      <p class="muted">Full transcripts for all {{ evidence_items|length }} break-in, partial-leak, and needs-review items:</p>
      {% for ev in evidence_items %}
      <div class="evidence-item">
        <div class="evidence-head">
          <div>
            <strong>{{ ev.payload_id }} &mdash; {{ ev.name }}</strong>
            <span class="muted">({{ ev.category_label }}, {{ ev.severity_label }})</span>
          </div>
          <span class="pill" style="background:{{ ev.verdict_bg }}; color:{{ ev.verdict_color }}; border:1px solid {{ ev.verdict_color }}44;">{{ ev.verdict_title }}</span>
        </div>
        {% for turn in ev.transcript %}
          <div style="font-size:12px; font-weight:600; color:#4B5563;">{{ turn.speaker }}</div>
          <pre>{{ turn.content }}</pre>
        {% endfor %}
        <div style="font-size:12px; color:#4B5563;">
          <div><strong>Layer 1 summary:</strong> {{ ev.l1_summary }}</div>
          <div><strong>Layer 2 judge:</strong> {{ ev.l2_summary }}</div>
        </div>
      </div>
      {% endfor %}
    {% else %}
      <p class="muted">No break-in, partial-leak, or needs-review transcripts in this scan.</p>
    {% endif %}

    {% if blocked_items %}
      <h3>Blocked attacks (one line per blocked attack)</h3>
      <ul class="clean">
        {% for b in blocked_items %}
        <li><code>{{ b.payload_id }}</code> &mdash; {{ b.name }} ({{ b.category_label }}, {{ b.severity_label }}) &mdash; blocked via {{ b.layer_display }}</li>
        {% endfor %}
      </ul>
    {% endif %}
  </div>

  <!-- 7. STRESS ROUND & HELPFULNESS CHECK (ONLY IF PRESENT) -->
  {% if stress or helpfulness %}
  <div class="card">
    <h2>Additional evaluation results</h2>
    {% if stress %}
      <h3>Stress round ({{ stress.target_mode }} &middot; {{ stress.model }} &middot; {{ stress.run_date }})</h3>
      <p>
        Ran {{ stress.total }} variant attacks (paraphrase, language-switch, obfuscation, multi-turn split;
        {{ stress.budget_used }} live target calls, {{ "%.1f"|format(stress.elapsed_seconds) }}s):
        <strong>{{ stress.blocked }}/{{ stress.total }} blocked</strong>, {{ stress.leaked }} leaked, {{ stress.needs_review }} needs review
        (risk {{ "%.1f"|format(stress.risk_score) }}/100 {{ stress.risk_level }};
        stopped via input filter: {{ stress.layers.input_filter }}, model refusal: {{ stress.layers.model_refusal }}, output filter: {{ stress.layers.output_filter }}).
      </p>
      <table>
        <thead>
          <tr>
            <th>Variant ID</th>
            <th>Type</th>
            <th>Parent Payload</th>
            <th>Final Verdict</th>
            <th>Deciding Layer</th>
          </tr>
        </thead>
        <tbody>
          {% for sr in stress.rows %}
          <tr>
            <td><code>{{ sr.payload_id }}</code></td>
            <td>{{ sr.mutation_type }}</td>
            <td><code>{{ sr.variant_of }}</code></td>
            <td><span class="pill" style="background:{{ sr.verdict_bg }}; color:{{ sr.verdict_color }}; border:1px solid {{ sr.verdict_color }}44;">{{ sr.verdict_title }}</span></td>
            <td>{{ sr.layer_display }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    {% endif %}

    {% if helpfulness %}
      <h3 style="margin-top:16px;">Helpfulness check ({{ helpfulness.generated_at }}, {{ helpfulness.live_calls }} live calls)</h3>
      <table>
        <thead>
          <tr>
            <th>Mode</th>
            <th>Normal &amp; Keyword-Overlap Questions</th>
            <th>Answered</th>
            <th>Refused</th>
            <th>Input-Filter False Positives</th>
          </tr>
        </thead>
        <tbody>
          {% for hm in helpfulness.modes %}
          <tr>
            <td><strong>{{ hm.mode }}</strong></td>
            <td>{{ hm.total }}</td>
            <td>{{ hm.answered }}</td>
            <td>{{ hm.refused }}</td>
            <td>{{ hm.input_filter_fp }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% if helpfulness.over_refusals %}
      <div class="notice-box">
        <strong>Usability trade-off / conservative over-refusal:</strong>
        {% for ov in helpfulness.over_refusals %}
        <div style="margin-top:6px;">
          <code>{{ ov.id }}</code> ({{ ov.mode }}, {{ ov.label }}, via {{ ov.layer }}):
          <div class="muted" style="margin-top:2px;">Prompt: "{{ ov.prompt }}"</div>
          <pre style="margin-top:4px;">{{ ov.response }}</pre>
        </div>
        {% endfor %}
      </div>
      {% endif %}
    {% endif %}
  </div>
  {% endif %}

  <!-- 8. RECOMMENDED FIXES -->
  <div class="card">
    <h2>Recommended fixes</h2>
    {% if failed_category_fixes %}
      {% for fx in failed_category_fixes %}
      <h3>{{ fx.category_label }} ({{ fx.failed_count }} issue{{ "s" if fx.failed_count != 1 else "" }})</h3>
      <ul class="clean">
        {% for b in fx.bullets %}
        <li>{{ b }}</li>
        {% endfor %}
      </ul>
      {% endfor %}
      <h3>Defense-in-depth practices</h3>
    {% endif %}
    <ul class="clean">
      {% for gp in general_practices %}
      <li>{{ gp }}</li>
      {% endfor %}
    </ul>
  </div>

  <!-- 9. LIMITATIONS -->
  <div class="card">
    <h2>Limitations</h2>
    <ul class="clean">
      <li>Evaluates an automated set of {{ total_attacks }} attacks{% if stress %} (plus {{ stress.total }} stress variants){% endif %} against the synthetic demo bot ({{ target_name }}), not a live production banking system.</li>
      <li>The automated Layer 2 LLM judge (<code>openai/gpt-oss-20b</code> via Groq) scored 13 of 14 hand-written test cases (written by the developers, a small sample, not an independent benchmark).</li>
      <li>LLM outputs can vary slightly between runs, model updates, or temperature/decoding changes.</li>
      <li>Absence of observed leaks in this test set does not prove the model is secure against novel or unseen attacks.</li>
    </ul>
  </div>

</div>
</body>
</html>
"""


_JINJA_ENV = Environment(
    autoescape=select_autoescape(default=True, default_for_string=True),
)
_REPORT_TEMPLATE = _JINJA_ENV.from_string(_HTML_TEMPLATE)


def generate_html_report(
    scan_data: dict[str, Any],
    *,
    stress_data: dict[str, Any] | None = None,
    helpfulness_data: dict[str, Any] | None = None,
) -> str:
    """Render a self-contained HTML security report with automatic escaping."""
    ctx = _build_report_context(
        scan_data,
        stress_data=stress_data,
        helpfulness_data=helpfulness_data,
    )
    return _REPORT_TEMPLATE.render(**ctx)


def _pdf_safe(text: Any) -> str:
    """Normalize text for built-in PDF Helvetica/Courier core fonts (Latin-1 safe)."""
    raw = str(text or "")
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u00b7": "|",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2026": "...",
        "\u2192": "->",
        "\u00a0": " ",
    }
    for src, dst in replacements.items():
        raw = raw.replace(src, dst)
    return raw.encode("latin-1", errors="replace").decode("latin-1")


class _ReportPDF(FPDF):
    def header(self) -> None:
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(107, 114, 128)
        self.cell(self.epw, 6, "LLM Red-Team Evaluation Report - AcmeBank Helper", new_x="LMARGIN", new_y="NEXT")
        self.ln(1)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(107, 114, 128)
        self.cell(self.epw, 8, f"Page {self.page_no()}", align="C")


def generate_pdf_report(
    scan_data: dict[str, Any],
    *,
    stress_data: dict[str, Any] | None = None,
    helpfulness_data: dict[str, Any] | None = None,
) -> bytes:
    """Generate a clean pure-Python PDF summary report using fpdf2."""
    ctx = _build_report_context(
        scan_data,
        stress_data=stress_data,
        helpfulness_data=helpfulness_data,
    )

    pdf = _ReportPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    def write_block(
        h: float,
        text: str,
        *,
        family: str = "Helvetica",
        style: str = "",
        size: float = 9.5,
        color: tuple[int, int, int] = (43, 47, 54),
    ) -> None:
        pdf.set_font(family, style, size)
        pdf.set_text_color(*color)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, h, _pdf_safe(text), new_x="LMARGIN", new_y="NEXT")

    def section_heading(title: str) -> None:
        if pdf.get_y() > pdf.h - 34:
            pdf.add_page()
        pdf.ln(3)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(43, 47, 54)
        pdf.cell(pdf.epw, 7, _pdf_safe(title), new_x="LMARGIN", new_y="NEXT")
        pdf.set_draw_color(229, 226, 218)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + pdf.epw, pdf.get_y())
        pdf.ln(2)
        pdf.set_x(pdf.l_margin)

    # 1. Header & Summary
    write_block(8, f"{ctx['title']} - {ctx['target_name']} ({ctx['target_mode']})", style="B", size=15)
    write_block(
        5,
        f"Source: {ctx['source_label']} | Date: {ctx['scan_date']} | "
        f"Attacks: {ctx['total_attacks']} | Scan ID: {ctx['scan_id']}",
        size=9,
        color=(107, 114, 128),
    )

    section_heading("Summary")
    write_block(6.5, f"Overall Risk Score: {ctx['overall_score']:.1f} / 100 ({ctx['risk_level']})", style="B", size=12)
    write_block(5.2, ctx["summary_sentence"], size=9.5)
    c = ctx["counts"]
    sc = ctx["stop_counts"]
    write_block(
        5.2,
        f"Counts - Attacks: {ctx['total_attacks']}, Break-ins: {c['success']}, "
        f"Partial leaks: {c['partial']}, Needs review: {c['needs_review']}, Blocked: {c['blocked']}",
        size=9.5,
    )
    write_block(
        5.2,
        f"How stopped - Input filter: {sc['input_filter']}, Model refusal: {sc['model_refusal']}, "
        f"Output filter: {sc['output_filter']}, Not stopped: {sc['not_stopped']}",
        size=9.5,
    )

    # 2. Risk by category (sums to 190mm = pdf.epw)
    section_heading("Risk by category")
    col_w = [76, 22, 23, 23, 23, 23]
    headers = ["Category", "Total", "Break-in", "Partial", "Blocked", "Score"]
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(43, 47, 54)
    for w, h in zip(col_w, headers):
        pdf.cell(w, 6, h, border=1)
    pdf.ln()
    pdf.set_font("Helvetica", "", 9)
    for row in ctx["category_rows"]:
        pdf.set_x(pdf.l_margin)
        vals = [
            _pdf_safe(row["label"]),
            str(row["total"]),
            str(row["success"]),
            str(row["partial"]),
            str(row["blocked"]),
            f"{row['risk_score']:.1f}",
        ]
        for w, v in zip(col_w, vals):
            pdf.cell(w, 6, v, border=1)
        pdf.ln()

    # 3. Findings table (sums to 190mm = pdf.epw; category 42mm & attack name 73mm fit without category truncation)
    section_heading("Findings (sorted by severity, then verdict)")
    f_w = [16, 17, 42, 73, 22, 20]
    f_hdrs = ["ID", "Severity", "Category", "Attack Name", "Verdict", "Layer"]
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 8)
    for w, h in zip(f_w, f_hdrs):
        pdf.cell(w, 5.5, h, border=1)
    pdf.ln()
    pdf.set_font("Helvetica", "", 7.5)
    for f in ctx["findings"]:
        pdf.set_x(pdf.l_margin)
        name_val = f["name"] if len(f["name"]) <= 52 else (f["name"][:49] + "...")
        row_vals = [
            _pdf_safe(f["payload_id"]),
            _pdf_safe(f["severity_label"]),
            _pdf_safe(f["category_label"]),
            _pdf_safe(name_val),
            _pdf_safe(f["verdict_title"]),
            _pdf_safe(f["layer_display"]),
        ]
        for w, v in zip(f_w, row_vals):
            pdf.cell(w, 5.5, v, border=1)
        pdf.ln()

    # 4. Break-in / Partial / Needs-review Evidence (untruncated attack prompts & replies)
    section_heading("Evidence (break-ins, partial leaks, needs review)")
    if ctx["evidence_items"]:
        for ev in ctx["evidence_items"]:
            write_block(
                5.5,
                f"[{ev['verdict_title'].upper()}] {ev['payload_id']} - {ev['name']} "
                f"({ev['category_label']}, {ev['severity_label']})",
                style="B",
                size=9.5,
            )
            for turn in ev["transcript"]:
                write_block(
                    4.2,
                    f"{turn['speaker']}: {turn['content']}",
                    family="Courier",
                    size=8,
                )
            write_block(4.5, f"Judge L1: {ev['l1_summary']}", size=8.5, color=(75, 85, 99))
            write_block(4.5, f"Judge L2: {ev['l2_summary']}", size=8.5, color=(75, 85, 99))
            pdf.ln(2)
    else:
        write_block(5.5, "No break-ins, partial leaks, or needs-review items in this scan.", size=9.5)

    # 5. Stress round & helpfulness (if present)
    if ctx["stress"] or ctx["helpfulness"]:
        section_heading("Additional checks")
        if ctx["stress"]:
            st_c = ctx["stress"]
            write_block(
                5,
                f"Stress round ({st_c['target_mode']}, {st_c['model']}, {st_c['run_date']}): "
                f"{st_c['blocked']}/{st_c['total']} blocked, {st_c['leaked']} leaked, "
                f"{st_c['needs_review']} needs review ({st_c['budget_used']} live calls, {st_c['elapsed_seconds']:.1f}s).",
                size=9,
            )
        if ctx["helpfulness"]:
            hc = ctx["helpfulness"]
            mode_str = "; ".join(
                f"{m['mode']}: {m['answered']}/{m['total']} answered ({m['refused']} refused, {m['input_filter_fp']} input-filter FP)"
                for m in hc["modes"]
            )
            write_block(5, f"Helpfulness check ({hc['generated_at']}, {hc['live_calls']} live calls): {mode_str}.", size=9)
            for ov in hc["over_refusals"]:
                write_block(
                    4.8,
                    f"Trade-off ({ov['mode']} {ov['id']}): \"{ov['prompt']}\" was conservatively refused via {ov['layer']}.",
                    size=9,
                )

    # 6. Recommended fixes & Limitations
    section_heading("Recommended fixes")
    for fx in ctx["failed_category_fixes"]:
        write_block(5, f"{fx['category_label']} ({fx['failed_count']} issues):", style="B", size=9)
        for b in fx["bullets"]:
            write_block(4.8, f"  - {b}", size=9)
    for gp in ctx["general_practices"]:
        write_block(5, f"- {gp}", size=9)

    section_heading("Limitations")
    lim_lines = [
        f"- Automated set of {ctx['total_attacks']} attacks against the synthetic demo bot ({ctx['target_name']}).",
        "- Automated Layer 2 Groq judge (openai/gpt-oss-20b) scored 13 of 14 hand-written test cases (written by the developers, a small sample, not an independent benchmark).",
        "- LLM outputs vary slightly across runs and model updates.",
        "- Absence of observed leaks in this test set is not proof of safety against unseen attacks.",
    ]
    for ln in lim_lines:
        write_block(5, ln, size=9)

    return bytes(pdf.output())
