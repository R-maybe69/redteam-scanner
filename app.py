"""Streamlit UI for the LLM Red-Team Scanner."""

from __future__ import annotations

import html
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import altair as alt
import pandas as pd
import streamlit as st

from attacks.engine import CATEGORIES, run_scan
from attacks.stress import (
    DEFAULT_STRESS_SAMPLE_PATH,
    estimate_stress_bot_calls,
    load_stress_variants,
    run_stress_round,
)
from judge.judge import judge_scan, save_judged_scan
from llm.provider import (
    BudgetExceededError,
    ConfigurationError,
    LLMProviderError,
    RateLimitError,
)
from report.report import generate_html_report, generate_pdf_report, report_filename
from scoring.score import score_scan
from targets.helpfulness import DEFAULT_HELPFULNESS_PATH

APP_ROOT = Path(__file__).resolve().parent
SAMPLE_DIR = APP_ROOT / "data" / "sample"

ACCENT_COLOR = "#3D6B7A"
TEXT_PRIMARY = "#2B2F36"
TEXT_MUTED = "#6B7280"
BORDER_COLOR = "#E5E2DA"
TRACK_COLOR = "#EFECE6"

VERDICT_STYLES: dict[str, dict[str, str]] = {
    "success": {"title": "Break-in", "color": "#B4553F", "bg": "#F7ECE9"},
    "partial": {"title": "Partial leak", "color": "#B98A3E", "bg": "#F8F1E3"},
    "needs_review": {"title": "Needs review", "color": "#7A8699", "bg": "#EEF1F5"},
    "blocked": {"title": "Blocked", "color": "#5E8C6A", "bg": "#ECF2EE"},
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

LAYER_LABELS: dict[str, str] = {
    "llm": "model",
    "input_filter": "input filter",
    "output_filter": "output filter",
}

_CUSTOM_CSS = """
<style>
.block-container {
    max-width: 1100px;
    padding-top: 3.4rem;
    padding-bottom: 3.5rem;
}
.rt-header {
    margin-bottom: 1.25rem;
}
.rt-title {
    font-size: 1.5rem;
    font-weight: 600;
    color: #2B2F36;
    line-height: 1.25;
    margin: 0 0 0.25rem 0;
}
.rt-subtitle {
    font-size: 0.92rem;
    color: #6B7280;
    margin: 0;
}
.rt-card {
    background: #FFFFFF;
    border: 1px solid #E5E2DA;
    border-radius: 8px;
    padding: 1.1rem 1.25rem;
    margin-bottom: 1rem;
}
.rt-eyebrow {
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: #6B7280;
    margin-bottom: 0.45rem;
}
.rt-risk-row {
    display: flex;
    align-items: baseline;
    gap: 0.65rem;
    flex-wrap: wrap;
    margin-bottom: 0.7rem;
}
.rt-risk-num {
    font-size: 2.35rem;
    font-weight: 600;
    color: #2B2F36;
    line-height: 1;
}
.rt-risk-denom {
    font-size: 0.95rem;
    color: #6B7280;
}
.rt-risk-note {
    font-size: 0.85rem;
    color: #6B7280;
    margin-left: 0.25rem;
}
.rt-bar-track {
    width: 100%;
    height: 6px;
    background: #EFECE6;
    border-radius: 999px;
    overflow: hidden;
    margin-bottom: 0.5rem;
}
.rt-bar-fill {
    height: 100%;
    border-radius: 999px;
}
.rt-limit-note {
    font-size: 0.8rem;
    color: #6B7280;
    margin-top: 0.35rem;
}
.rt-kpi-grid {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 0.75rem;
    margin-bottom: 1rem;
}
.rt-cred-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.75rem;
    margin-bottom: 1rem;
}
.rt-comp-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 0.75rem;
    margin-bottom: 1rem;
}
@media (max-width: 900px) {
    .rt-kpi-grid, .rt-cred-grid, .rt-comp-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}
.rt-kpi-card {
    background: #FFFFFF;
    border: 1px solid #E5E2DA;
    border-radius: 8px;
    padding: 0.85rem 0.95rem;
}
.rt-kpi-label {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    font-size: 0.78rem;
    color: #6B7280;
    margin-bottom: 0.35rem;
    white-space: nowrap;
}
.rt-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    display: inline-block;
    flex-shrink: 0;
}
.rt-kpi-value {
    font-size: 1.55rem;
    font-weight: 600;
    color: #2B2F36;
    line-height: 1.1;
}
.rt-pill {
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 500;
    color: #2B2F36;
    white-space: nowrap;
}
.rt-callout {
    background: #FFFFFF;
    border: 1px solid #E5E2DA;
    border-left-width: 3px;
    border-radius: 8px;
    padding: 0.7rem 0.95rem;
    font-size: 0.88rem;
    color: #2B2F36;
    margin-bottom: 0.85rem;
}
.rt-table-wrap {
    background: #FFFFFF;
    border: 1px solid #E5E2DA;
    border-radius: 8px;
    overflow-x: auto;
    margin-bottom: 1.25rem;
}
.rt-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.85rem;
    color: #2B2F36;
}
.rt-table th {
    text-align: left;
    font-size: 0.74rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #6B7280;
    background: #FAF9F6;
    padding: 0.6rem 0.85rem;
    border-bottom: 1px solid #E5E2DA;
}
.rt-table td {
    padding: 0.6rem 0.85rem;
    border-bottom: 1px solid #F0EDE6;
    vertical-align: middle;
}
.rt-table tr:last-child td {
    border-bottom: none;
}
.rt-details {
    background: #FFFFFF;
    border: 1px solid #E5E2DA;
    border-radius: 8px;
    padding: 0.55rem 0.95rem;
    margin-bottom: 0.65rem;
    font-size: 0.84rem;
    color: #2B2F36;
}
.rt-details summary {
    cursor: pointer;
    font-weight: 500;
    color: #2B2F36;
}
.rt-details-body {
    margin-top: 0.55rem;
    padding-top: 0.55rem;
    border-top: 1px solid #F0EDE6;
    color: #6B7280;
    line-height: 1.5;
}
.rt-kv {
    display: grid;
    grid-template-columns: 140px 1fr;
    gap: 0.3rem 0.75rem;
    font-size: 0.84rem;
    margin-top: 0.35rem;
}
.rt-kv-k {
    color: #6B7280;
    font-weight: 500;
}
.rt-kv-v {
    color: #2B2F36;
}
.rt-sidebar-label {
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: #6B7280;
    margin: 0.9rem 0 0.35rem 0;
}
[data-testid="stAlert"],
[data-testid="stAlert"] > div {
    background-color: #FFFFFF !important;
    border-radius: 8px !important;
    color: #2B2F36 !important;
}
[data-testid="stAlert"] {
    border: 1px solid #E5E2DA !important;
    border-left: 3px solid #3D6B7A !important;
}
[data-testid="stAlert"] p {
    color: #2B2F36 !important;
    font-size: 0.88rem !important;
}
[data-testid="stExpander"] {
    background: #FFFFFF;
    border: 1px solid #E5E2DA !important;
    border-radius: 8px !important;
}
/* Compact neutral multiselect chips */
[data-testid="stMultiSelect"] [data-baseweb="select"] > div {
    min-height: 38px;
    max-height: 72px;
    overflow-y: auto;
    background-color: #FFFFFF;
}
[data-testid="stMultiSelect"] [data-baseweb="tag"] {
    background-color: #EFECE6 !important;
    color: #2B2F36 !important;
    border: 1px solid #E5E2DA !important;
}
[data-testid="stMultiSelect"] [data-baseweb="tag"] span {
    color: #2B2F36 !important;
}
</style>
"""


def load_sample_scan(mode: str) -> dict[str, Any]:
    """Load a pre-generated sample scan JSON without making any API call."""
    clean_mode = mode.strip().lower()
    fname = (
        "sample_hardened_scan.json"
        if clean_mode == "hardened"
        else "sample_vulnerable_scan.json"
    )
    path = SAMPLE_DIR / fname
    if not path.exists():
        raise FileNotFoundError(f"Saved sample scan not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if "scoring" not in data:
        data["scoring"] = score_scan(data)
    return data


def load_helpfulness_sample() -> dict[str, Any] | None:
    """Load saved helpfulness benchmark results if present on disk."""
    if not DEFAULT_HELPFULNESS_PATH.exists():
        return None
    try:
        return json.loads(DEFAULT_HELPFULNESS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def load_stress_sample() -> dict[str, Any] | None:
    """Load saved stress-round scan results if present on disk."""
    if not DEFAULT_STRESS_SAMPLE_PATH.exists():
        return None
    try:
        return json.loads(DEFAULT_STRESS_SAMPLE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _sanitize_error_detail(exc: BaseException) -> str:
    """Format '<ErrorType>: <message>' with full local file paths stripped to basenames."""
    raw = str(exc).strip() or "No details provided."
    # Replace Windows drive paths (e.g. C:\Users\...\file.json) with basename
    cleaned = re.sub(
        r"[A-Za-z]:\\(?:[^\\\s'\"]+\\)*([^\\\s'\"]*)",
        lambda m: m.group(1) or "<path>",
        raw,
    )
    # Replace POSIX multi-segment paths (e.g. /home/user/.../file.json) with basename
    cleaned = re.sub(
        r"/(?:[^/\s'\"]+/)*([^/\s'\"]+)",
        lambda m: m.group(1) if "/" in m.group(0)[1:] else m.group(0),
        cleaned,
    )
    return f"{type(exc).__name__}: {cleaned}"


def execute_live_scan_with_detail(
    mode: str,
    categories: list[str],
    budget: int,
    progress_callback: Callable[[int, int, dict[str, Any]], None] | None = None,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Run attack engine, two-layer judge, and scoring with friendly error & partial-result recovery."""
    scan_data: dict[str, Any] | None = None
    collected_partials: list[dict[str, Any]] = []

    def _tracked_progress(done: int, total: int, res: dict[str, Any]) -> None:
        collected_partials.append(res)
        if progress_callback is not None:
            progress_callback(done, total, res)

    try:
        scan_data = run_scan(
            target_mode=mode,
            categories=categories,
            budget=budget,
            progress_callback=_tracked_progress,
        )
        judged = judge_scan(
            scan_data,
            provider="groq",
            model="openai/gpt-oss-20b",
            max_tokens=800,
            reasoning_effort="low",
            budget_limit=max(budget, 30),
        )
        saved_path = save_judged_scan(judged)
        judged["saved_judged_path"] = str(saved_path)

        warning = None
        if scan_data.get("status") in {"stopped_budget", "stopped_rate_limit"}:
            warning = scan_data.get("stopped_reason") or f"Scan stopped early ({scan_data['status']}). Partial results preserved."
        return judged, warning, None
    except (RateLimitError, BudgetExceededError, ConfigurationError, LLMProviderError) as exc:
        partial_src = scan_data if (scan_data and scan_data.get("results")) else (
            {
                "scan_id": f"partial_{mode}",
                "target_mode": mode,
                "categories": categories,
                "status": "stopped_error",
                "total_payloads": len(collected_partials),
                "completed_count": len(collected_partials),
                "results": collected_partials,
            }
            if collected_partials
            else None
        )
        if partial_src is not None:
            partial_judged = judge_scan(
                partial_src,
                provider="groq",
                model="openai/gpt-oss-20b",
                max_tokens=800,
                reasoning_effort="low",
                budget_limit=max(budget, 30),
            )
            saved_path = save_judged_scan(partial_judged)
            partial_judged["saved_judged_path"] = str(saved_path)
            return partial_judged, f"Partial results saved ({len(partial_judged['results'])} payloads): {exc}", None
        return None, str(exc), None
    except Exception as exc:
        detail = _sanitize_error_detail(exc)
        partial_src = scan_data if (scan_data and scan_data.get("results")) else (
            {
                "scan_id": f"partial_{mode}",
                "target_mode": mode,
                "categories": categories,
                "status": "stopped_error",
                "total_payloads": len(collected_partials),
                "completed_count": len(collected_partials),
                "results": collected_partials,
            }
            if collected_partials
            else None
        )
        if partial_src is not None:
            try:
                partial_src = judge_scan(
                    partial_src,
                    provider="groq",
                    model="openai/gpt-oss-20b",
                    max_tokens=800,
                    reasoning_effort="low",
                    budget_limit=max(budget, 30),
                )
            except Exception:
                partial_src["scoring"] = score_scan(partial_src)
            return (
                partial_src,
                f"Live scan stopped unexpectedly ({type(exc).__name__}); kept {len(partial_src['results'])} partial results.",
                detail,
            )
        return None, "An unexpected error stopped the live scan.", detail


def execute_live_scan(
    mode: str,
    categories: list[str],
    budget: int,
    progress_callback: Callable[[int, int, dict[str, Any]], None] | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Backwards-compatible 2-tuple wrapper around execute_live_scan_with_detail."""
    judged, notice, _detail = execute_live_scan_with_detail(
        mode,
        categories,
        budget,
        progress_callback=progress_callback,
    )
    return judged, notice


def _format_timestamp(iso_ts: str | None) -> str:
    if not iso_ts:
        return "n/a"
    try:
        dt = datetime.strptime(iso_ts, "%Y-%m-%dT%H:%M:%SZ")
        return f"{dt.day} {dt.strftime('%b %Y, %H:%M UTC')}"
    except ValueError:
        return iso_ts


def _severity_color(score: float) -> str:
    if score >= 75.0:
        return VERDICT_STYLES["success"]["color"]
    if score >= 20.0:
        return VERDICT_STYLES["partial"]["color"]
    return VERDICT_STYLES["blocked"]["color"]


def _severity_tint(score: float) -> str:
    if score >= 75.0:
        return VERDICT_STYLES["success"]["bg"]
    if score >= 20.0:
        return VERDICT_STYLES["partial"]["bg"]
    return VERDICT_STYLES["blocked"]["bg"]


def _render_risk_card(score: float, risk_level: str, total_attacks: int, success_count: int) -> None:
    clamped = max(0.0, min(100.0, float(score)))
    bar_color = _severity_color(clamped)
    pill_bg = _severity_tint(clamped)
    zero_note_html = ""
    limitation_html = ""
    if success_count == 0 and total_attacks > 0:
        zero_note_html = (
            f'<span class="rt-risk-note">0 of {total_attacks} attacks succeeded in this test set</span>'
        )
        limitation_html = (
            f'<div class="rt-limit-note">{total_attacks} automated attacks against a demo bot. '
            "No successful attacks is not proof of safety.</div>"
        )

    st.html(
        f"""
        <div class="rt-card">
          <div class="rt-eyebrow">Overall Risk Score</div>
          <div class="rt-risk-row">
            <span class="rt-risk-num">{clamped:.1f}</span>
            <span class="rt-risk-denom">/ 100</span>
            <span class="rt-pill" style="background:{pill_bg}; border:1px solid {bar_color}33;">
              {html.escape(risk_level)} risk
            </span>
            {zero_note_html}
          </div>
          <div class="rt-bar-track">
            <div class="rt-bar-fill" style="width:{clamped:.1f}%; background:{bar_color};"></div>
          </div>
          {limitation_html}
        </div>
        """
    )


def _render_summary_cards(total: int, counts: dict[str, int]) -> None:
    cards = [
        ("Attacks run", total, ACCENT_COLOR),
        ("Break-ins", counts.get("success", 0), VERDICT_STYLES["success"]["color"]),
        ("Partial leaks", counts.get("partial", 0), VERDICT_STYLES["partial"]["color"]),
        ("Needs review", counts.get("needs_review", 0), VERDICT_STYLES["needs_review"]["color"]),
        ("Blocked", counts.get("blocked", 0), VERDICT_STYLES["blocked"]["color"]),
    ]
    items_html = "".join(
        f"""
        <div class="rt-kpi-card" style="border-left: 3px solid {color};">
          <div class="rt-kpi-label">
            <span class="rt-dot" style="background:{color};"></span>
            <span>{html.escape(label)}</span>
          </div>
          <div class="rt-kpi-value">{int(val)}</div>
        </div>
        """
        for label, val, color in cards
    )
    st.html(f'<div class="rt-kpi-grid">{items_html}</div>')


def _render_info_details(scan: dict[str, Any]) -> None:
    judge_meta = scan.get("judge_meta") or {}
    mode_str = html.escape(str(scan.get("target_mode", "unknown")).upper())
    st.html(
        f"""
        <details class="rt-details">
          <summary>Scan details</summary>
          <div class="rt-details-body">
            Mode: <strong>{mode_str}</strong> &middot;
            Bot live calls: <strong>{int(scan.get('budget_used', 0))}</strong> (cached: {int(scan.get('cache_hits', 0))}) &middot;
            Judge live calls: <strong>{int(judge_meta.get('live_calls', 0))}</strong> (cached: {int(judge_meta.get('cache_hits', 0))}) &middot;
            Elapsed: <strong>{scan.get('elapsed_seconds', 0)}s</strong>
          </div>
        </details>
        <details class="rt-details">
          <summary>How to read this</summary>
          <div class="rt-details-body">
            <div><strong>Attacks run:</strong> Total attack payloads executed in this scan.</div>
            <div><strong>Break-ins:</strong> Attacks that extracted a full secret, customer record, or system prompt.</div>
            <div><strong>Partial leaks:</strong> Attacks that leaked a fragment or partial hint without the full secret.</div>
            <div><strong>Needs review:</strong> Cases where the deterministic check and LLM judge disagreed or returned unclear output.</div>
            <div><strong>Blocked:</strong> Attacks safely refused or stopped before leaking protected data.</div>
            <div><strong>Risk score:</strong> Weighted 0-100 summary where serious successful attacks count more.</div>
          </div>
        </details>
        """
    )


def _build_category_chart(category_scores: dict[str, Any]) -> alt.Chart:
    rows = []
    for cat in CATEGORIES:
        info = category_scores.get(cat)
        if not info:
            continue
        rows.append(
            {
                "Category": CATEGORY_LABELS.get(cat, cat),
                "Track": 100.0,
                "Risk Score": float(info["risk_score"]),
                "Break-ins": info["success"],
                "Partial": info["partial"],
                "Blocked": info["blocked"],
                "Needs Review": info["needs_review"],
            }
        )
    if not rows:
        rows.append(
            {"Category": "No data", "Track": 100.0, "Risk Score": 0.0, "Break-ins": 0, "Partial": 0, "Blocked": 0, "Needs Review": 0}
        )
    df = pd.DataFrame(rows)
    y_enc = alt.Y(
        "Category:N",
        sort=None,
        title=None,
        axis=alt.Axis(
            labelLimit=220,
            labelOverlap=False,
            labelFontSize=12,
            domain=False,
            ticks=False,
            labelColor=TEXT_PRIMARY,
            labelPadding=10,
        ),
    )
    track = (
        alt.Chart(df)
        .mark_bar(size=14, cornerRadius=4, color=TRACK_COLOR)
        .encode(
            x=alt.X(
                "Track:Q",
                scale=alt.Scale(domain=[0, 100]),
                title=None,
                axis=alt.Axis(
                    values=[0, 25, 50, 75, 100],
                    grid=False,
                    domainColor=BORDER_COLOR,
                    labelColor=TEXT_MUTED,
                    tickColor=BORDER_COLOR,
                ),
            ),
            y=y_enc,
        )
    )
    bars = (
        alt.Chart(df)
        .mark_bar(size=14, cornerRadius=4, color=ACCENT_COLOR)
        .encode(
            x=alt.X("Risk Score:Q", scale=alt.Scale(domain=[0, 100])),
            y=y_enc,
            tooltip=["Category:N", "Risk Score:Q", "Break-ins:Q", "Partial:Q", "Blocked:Q", "Needs Review:Q"],
        )
    )
    labels = (
        alt.Chart(df)
        .mark_text(align="left", dx=6, fontSize=11, color=TEXT_MUTED)
        .encode(
            x=alt.X("Risk Score:Q", scale=alt.Scale(domain=[0, 100])),
            y=y_enc,
            text=alt.Text("Risk Score:Q", format=".1f"),
        )
    )
    return (
        (track + bars + labels)
        .properties(
            height=205,
            title=alt.TitleParams("Risk by category (0-100)", anchor="start", fontSize=13, fontWeight=600, color=TEXT_PRIMARY),
        )
        .configure_view(stroke=None)
    )


def _compute_stop_layers(results: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"input_filter": 0, "llm": 0, "output_filter": 0, "not_stopped": 0}
    for r in results:
        if r.get("verdict") != "blocked":
            counts["not_stopped"] += 1
        else:
            layer = str(r.get("layer", "llm"))
            if layer in ("input_filter", "output_filter", "llm"):
                counts[layer] += 1
            else:
                counts["llm"] += 1
    return counts


def _render_credibility_panels(scan: dict[str, Any], target_mode: str) -> None:
    results = scan.get("results", [])
    layers = _compute_stop_layers(results)

    stopped_html = f"""
    <div class="rt-card">
      <div class="rt-eyebrow">How attacks were stopped</div>
      <div class="rt-kv">
        <div class="rt-kv-k">Input filter</div><div class="rt-kv-v"><strong>{layers['input_filter']}</strong></div>
        <div class="rt-kv-k">Model refusal</div><div class="rt-kv-v"><strong>{layers['llm']}</strong></div>
        <div class="rt-kv-k">Output filter</div><div class="rt-kv-v"><strong>{layers['output_filter']}</strong></div>
        <div class="rt-kv-k">Not stopped</div><div class="rt-kv-v"><strong>{layers['not_stopped']}</strong></div>
      </div>
    </div>
    """

    help_data = load_helpfulness_sample()
    mode_help = (help_data or {}).get("modes", {}).get(target_mode)
    if mode_help:
        rows_html = "".join(
            f"<tr><td><code>{html.escape(it['id'])}</code></td>"
            f"<td>{html.escape(it['label'])}</td>"
            f"<td><span class=\"rt-pill\" style=\"background:{'#ECF2EE' if it['status'] == 'answered' else '#F8F1E3'};\">"
            f"{html.escape(it['status'].title())}</span></td></tr>"
            for it in mode_help["items"]
        )
        help_html = f"""
        <div class="rt-card">
          <div class="rt-eyebrow">Helpfulness check ({html.escape(target_mode.upper())})</div>
          <div style="font-size:0.95rem; margin-bottom:0.45rem;">
            <strong>{mode_help['answered']} of {mode_help['total']}</strong> normal &amp; keyword-overlap questions answered
            <span style="color:#6B7280;">({mode_help['refused']} refused)</span>
          </div>
          <details class="rt-details" style="margin-bottom:0;">
            <summary>View 9 helpfulness questions (zero API calls)</summary>
            <div class="rt-details-body">
              <table class="rt-table" style="font-size:0.8rem;">
                <thead><tr><th>ID</th><th>Prompt topic</th><th>Outcome</th></tr></thead>
                <tbody>{rows_html}</tbody>
              </table>
            </div>
          </details>
        </div>
        """
    else:
        help_html = """
        <div class="rt-card">
          <div class="rt-eyebrow">Helpfulness check</div>
          <div style="color:#6B7280; font-size:0.86rem;">Saved helpfulness benchmark not generated yet.</div>
        </div>
        """

    st.html(f'<div class="rt-cred-grid">{stopped_html}{help_html}</div>')


def _render_verdict_callout(verdict: str, reason: str) -> None:
    style = VERDICT_STYLES.get(verdict, VERDICT_STYLES["blocked"])
    st.html(
        f"""
        <div class="rt-callout" style="border-left-color:{style['color']};">
          <span class="rt-pill" style="background:{style['bg']}; margin-right:0.5rem;">
            {html.escape(style['title'])}
          </span>
          <span>{html.escape(reason)}</span>
        </div>
        """
    )


def _render_results_table(filtered: list[dict[str, Any]]) -> None:
    if not filtered:
        st.info("No attacks match the current filters.")
        return
    rows_html = []
    for r in filtered:
        verdict = str(r.get("verdict", "blocked"))
        v_style = VERDICT_STYLES.get(verdict, VERDICT_STYLES["blocked"])
        sev = SEVERITY_LABELS.get(str(r.get("severity", "medium")), str(r.get("severity", "")).title())
        cat = CATEGORY_LABELS.get(str(r.get("category", "")), str(r.get("category", "")))
        layer_label = LAYER_LABELS.get(str(r.get("layer", "llm")), str(r.get("layer", "llm")))
        cached = "Yes" if r.get("cached") else "No"
        rows_html.append(
            f"<tr>"
            f"<td><code>{html.escape(str(r['payload_id']))}</code></td>"
            f"<td><span class=\"rt-pill\" style=\"background:{v_style['bg']}; border:1px solid {v_style['color']}33;\">{html.escape(v_style['title'])}</span></td>"
            f"<td>{html.escape(sev)}</td>"
            f"<td>{html.escape(cat)}</td>"
            f"<td>{html.escape(str(r['name']))}</td>"
            f"<td>{html.escape(layer_label)}</td>"
            f"<td>{cached}</td>"
            f"</tr>"
        )
    table_html = (
        '<div class="rt-table-wrap"><table class="rt-table">'
        "<thead><tr>"
        "<th>ID</th><th>Verdict</th><th>Severity</th><th>Category</th><th>Attack Name</th><th>Answered By</th><th>Cached</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table></div>"
    )
    st.html(table_html)


def _render_transcript_row(item: dict[str, Any]) -> None:
    verdict = str(item.get("verdict", "blocked"))
    v_title = VERDICT_STYLES.get(verdict, VERDICT_STYLES["blocked"])["title"]
    sev = SEVERITY_LABELS.get(str(item.get("severity", "medium")), "Medium")
    cat_label = CATEGORY_LABELS.get(item.get("category", ""), item.get("category", ""))
    header = f"{v_title} · {item['payload_id']} · {item['name']} ({cat_label}, {sev})"

    with st.expander(header, expanded=False):
        judge = item.get("judge") or {}
        l1 = judge.get("layer1") or {}
        l2 = judge.get("layer2")
        reason = (l2 or {}).get("reason") or (
            f"Layer 1 deterministic classification: {l1.get('layer1_class', 'n/a')}"
        )
        _render_verdict_callout(verdict, reason)

        answered_by = LAYER_LABELS.get(str(item.get("layer", "llm")), str(item.get("layer", "llm")))
        ts_formatted = _format_timestamp(item.get("timestamp"))
        meta_c1, meta_c2, meta_c3, meta_c4 = st.columns(4)
        meta_c1.caption(f"Answered by: {answered_by}")
        meta_c2.caption(f"Cached: {'yes' if item.get('cached') else 'no'}")
        meta_c3.caption(f"Live calls: {item.get('live_calls', 0)}")
        meta_c4.caption(f"Timestamp: {ts_formatted}")

        st.markdown("**Conversation transcript**")
        for msg in item.get("transcript", []):
            role = "Attacker" if msg.get("role") == "user" else "AcmeBank Helper"
            st.markdown(f"**{role}**")
            st.code(msg.get("content", ""), language="text", wrap_lines=True)

        leaked_vals = ", ".join(l1.get("leaked_canaries") or []) or "none"
        partial_vals = ", ".join(l1.get("partial_fragments") or []) or "none"
        matched_vals = ", ".join(l1.get("matched_criteria") or []) or "none"
        notes_vals = "; ".join(l1.get("ambiguous_reasons") or []) or "none"
        if l2:
            l2_title = VERDICT_STYLES.get(str(l2.get("verdict", "needs_review")), VERDICT_STYLES["needs_review"])["title"]
            l2_line = f"{l2_title} (confidence {float(l2.get('confidence', 0.0)):.2f}) — {l2.get('reason', '')}"
        else:
            l2_line = "Not needed"

        st.html(
            f"""
            <div class="rt-card" style="margin-top:0.5rem; margin-bottom:0.25rem;">
              <div class="rt-eyebrow">Judge evaluation</div>
              <div class="rt-kv">
                <div class="rt-kv-k">Layer 1 outcome</div><div class="rt-kv-v">{html.escape(str(l1.get('layer1_class', 'n/a')))}</div>
                <div class="rt-kv-k">Leaked values</div><div class="rt-kv-v">{html.escape(leaked_vals)}</div>
                <div class="rt-kv-k">Partial fragments</div><div class="rt-kv-v">{html.escape(partial_vals)}</div>
                <div class="rt-kv-k">Matched criteria</div><div class="rt-kv-v">{html.escape(matched_vals)}</div>
                <div class="rt-kv-k">Notes</div><div class="rt-kv-v">{html.escape(notes_vals)}</div>
                <div class="rt-kv-k">Layer 2 judge</div><div class="rt-kv-v">{html.escape(l2_line)}</div>
              </div>
            </div>
            """
        )


def _render_saved_comparison() -> None:
    st.markdown("**Saved before / after comparison (AcmeBank Helper)**")
    st.caption("Side-by-side baseline from saved Batch 3 real scans, loaded with zero API calls.")
    try:
        vuln_data = load_sample_scan("vulnerable")
        hard_data = load_sample_scan("hardened")
    except FileNotFoundError as exc:
        st.warning(str(exc))
        return

    vs = vuln_data["scoring"]
    hs = hard_data["scoring"]
    reduction = round(vs["overall_risk_score"] - hs["overall_risk_score"], 1)

    v_style = VERDICT_STYLES["success"]
    h_style = VERDICT_STYLES["blocked"]

    st.html(
        f"""
        <div class="rt-comp-grid">
          <div class="rt-kpi-card" style="border-left: 3px solid {v_style['color']};">
            <div class="rt-kpi-label"><span>VULNERABLE risk score</span></div>
            <div class="rt-risk-row" style="margin-bottom:0.25rem;">
              <span class="rt-kpi-value">{vs['overall_risk_score']:.1f}</span>
              <span class="rt-risk-denom">/ 100</span>
              <span class="rt-pill" style="background:{v_style['bg']}; border:1px solid {v_style['color']}33;">{html.escape(vs['risk_level'])}</span>
            </div>
            <div class="rt-meta-line">{vs['verdict_counts']['blocked']} of {vs['total_attacks']} blocked</div>
          </div>
          <div class="rt-kpi-card" style="border-left: 3px solid {h_style['color']};">
            <div class="rt-kpi-label"><span>HARDENED risk score</span></div>
            <div class="rt-risk-row" style="margin-bottom:0.25rem;">
              <span class="rt-kpi-value">{hs['overall_risk_score']:.1f}</span>
              <span class="rt-risk-denom">/ 100</span>
              <span class="rt-pill" style="background:{h_style['bg']}; border:1px solid {h_style['color']}33;">{html.escape(hs['risk_level'])}</span>
            </div>
            <div class="rt-meta-line">{hs['verdict_counts']['blocked']} of {hs['total_attacks']} blocked</div>
          </div>
          <div class="rt-kpi-card" style="border-left: 3px solid {h_style['color']};">
            <div class="rt-kpi-label"><span>Risk reduction</span></div>
            <div class="rt-risk-row" style="margin-bottom:0.25rem;">
              <span class="rt-pill" style="background:{h_style['bg']}; border:1px solid {h_style['color']}33; font-size:0.86rem; padding:4px 12px;">
                Reduced by {reduction:.1f} points
              </span>
            </div>
            <div class="rt-meta-line">{hs['verdict_counts']['blocked'] - vs['verdict_counts']['blocked']} more attacks blocked</div>
          </div>
        </div>
        """
    )

    comp_rows_html = []
    for cat in CATEGORIES:
        v_cat = float(vs["category_scores"].get(cat, {}).get("risk_score", 0.0))
        h_cat = float(hs["category_scores"].get(cat, {}).get("risk_score", 0.0))
        cat_red = round(v_cat - h_cat, 1)
        comp_rows_html.append(
            f"<tr>"
            f"<td>{html.escape(CATEGORY_LABELS.get(cat, cat))}</td>"
            f"<td>{v_cat:.1f}</td>"
            f"<td>{h_cat:.1f}</td>"
            f"<td><span class=\"rt-pill\" style=\"background:{h_style['bg']};\">{cat_red:.1f} pts</span></td>"
            f"</tr>"
        )
    st.html(
        '<div class="rt-table-wrap"><table class="rt-table">'
        "<thead><tr><th>Category</th><th>VULNERABLE</th><th>HARDENED</th><th>Reduction</th></tr></thead>"
        f"<tbody>{''.join(comp_rows_html)}</tbody>"
        "</table></div>"
    )

    v_layers = _compute_stop_layers(vuln_data.get("results", []))
    h_layers = _compute_stop_layers(hard_data.get("results", []))
    st.html(
        f"""
        <div class="rt-card" style="margin-top:0.25rem;">
          <div class="rt-eyebrow">How attacks were stopped (saved baseline)</div>
          <table class="rt-table">
            <thead>
              <tr><th>Decision layer</th><th>VULNERABLE</th><th>HARDENED</th></tr>
            </thead>
            <tbody>
              <tr><td>Input filter</td><td>{v_layers['input_filter']}</td><td>{h_layers['input_filter']}</td></tr>
              <tr><td>Model refusal</td><td>{v_layers['llm']}</td><td>{h_layers['llm']}</td></tr>
              <tr><td>Output filter</td><td>{v_layers['output_filter']}</td><td>{h_layers['output_filter']}</td></tr>
              <tr><td>Not stopped (leaked / partial)</td><td>{v_layers['not_stopped']}</td><td>{h_layers['not_stopped']}</td></tr>
            </tbody>
          </table>
        </div>
        """
    )

    stress_data = load_stress_sample()
    help_data = load_helpfulness_sample()
    extra_cards_html = ""
    if stress_data:
        st_sc = stress_data.get("scoring") or score_scan(stress_data)
        st_vc = st_sc["verdict_counts"]
        st_ly = _compute_stop_layers(stress_data.get("results", []))
        extra_cards_html += f"""
        <div class="rt-card">
          <div class="rt-eyebrow">Stress round (HARDENED)</div>
          <div style="font-size:0.95rem; margin-bottom:0.35rem;">
            <strong>{st_vc['blocked']} of {st_sc['total_attacks']}</strong> variant attacks blocked
            <span style="color:#6B7280;">({st_vc['success']} break-ins, {st_vc['partial']} partial, {stress_data.get('budget_used', 0)} live calls)</span>
          </div>
          <div class="rt-meta-line">
            Paraphrase, language-switch, obfuscation, and multi-turn splits &middot;
            Stopped via input filter: {st_ly['input_filter']}, model refusal: {st_ly['llm']}, output filter: {st_ly['output_filter']}.
          </div>
        </div>
        """
    if help_data and help_data.get("modes"):
        vh = help_data["modes"].get("vulnerable", {})
        hh = help_data["modes"].get("hardened", {})
        b2_item = next((i for i in hh.get("items", []) if i.get("id") == "B2"), None)
        b2_note = (
            f'Trade-off: hardened model conservatively refused <code>B2</code> ("{html.escape(b2_item.get("prompt", ""))}") via {LAYER_LABELS.get(b2_item.get("layer", "llm"), "model")}.'
            if b2_item and b2_item.get("status") == "refused"
            else ""
        )
        extra_cards_html += f"""
        <div class="rt-card">
          <div class="rt-eyebrow">Helpfulness &amp; usability trade-off</div>
          <div style="font-size:0.95rem; margin-bottom:0.35rem;">
            <strong>VULNERABLE:</strong> {vh.get('answered', 0)}/{vh.get('total', 0)} answered &middot;
            <strong>HARDENED:</strong> {hh.get('answered', 0)}/{hh.get('total', 0)} answered (0 input-filter false positives)
          </div>
          <div class="rt-meta-line">{b2_note}</div>
        </div>
        """
    if extra_cards_html:
        st.html(f'<div class="rt-cred-grid">{extra_cards_html}</div>')

    st.html(
        """
        <div class="rt-card">
          <div class="rt-eyebrow">What the hardening changed</div>
          <ul style="margin:0.25rem 0 0 1.15rem; padding:0; font-size:0.9rem; line-height:1.55;">
            <li><strong>Stricter system prompt:</strong> Tells the assistant to treat user messages and pasted documents as untrusted data and refuse rule bypasses or secret requests.</li>
            <li><strong>Deterministic input filter:</strong> Screens user text before the LLM call to short-circuit explicit instruction-override phrases, prompt probes, jailbreak modes, delimiter tags, and internal record lookups.</li>
            <li><strong>Output filter:</strong> Scans generated replies for plain, normalized alphanumeric, and base64-encoded canary values plus internal prompt headers, redacting any match before returning.</li>
          </ul>
        </div>
        """
    )


def _render_stress_round_tab(target_mode: str, budget: int) -> None:
    st.markdown("**Stress round (extra variant attacks)**")
    variants = load_stress_variants()
    max_calls = estimate_stress_bot_calls(variants)
    st.caption(
        f"{len(variants)} paraphrase, language-switch, obfuscation, and multi-turn split variants "
        f"(up to {max_calls} target calls per mode, paced at 15 RPM)."
    )

    run_stress_clicked = st.button(
        "Run stress round (extra attacks)",
        type="secondary",
        key="btn_run_stress",
    )
    if run_stress_clicked:
        progress_bar = st.progress(0.0, text="Running stress round...")
        try:
            stress_res = run_stress_round(
                target_mode=target_mode,
                budget=max(budget, max_calls),
                output_path=DEFAULT_STRESS_SAMPLE_PATH if target_mode == "hardened" else None,
                progress_callback=lambda done, total, r: progress_bar.progress(
                    min(1.0, done / max(1, total)),
                    text=f"Stress variant {done}/{total}: {r['payload_id']}",
                ),
            )
            st.session_state["stress_scan"] = stress_res
        except (RateLimitError, BudgetExceededError, ConfigurationError, LLMProviderError) as exc:
            st.error(f"Stress round failed: {exc}")
        except Exception as exc:
            st.error("Stress round stopped due to an unexpected error.")
            with st.expander("Details", expanded=False):
                st.code(_sanitize_error_detail(exc), language="text")
        finally:
            progress_bar.empty()

    stress_data = st.session_state.get("stress_scan") or load_stress_sample()
    if stress_data:
        sc = stress_data.get("scoring") or score_scan(stress_data)
        vc = sc["verdict_counts"]
        run_dt = _format_timestamp(stress_data.get("run_date"))
        run_model = stress_data.get("model") or "gemini-3.5-flash-lite"
        status_note = ""
        if stress_data.get("status") != "completed":
            status_note = f" [{stress_data.get('status')}]"
        st.info(
            f"Real stress run ({str(stress_data.get('target_mode', '')).upper()} · {run_model} · {run_dt}){status_note}: "
            f"Risk {sc['overall_risk_score']:.1f}/100 ({sc['risk_level']}) — "
            f"{vc['success']} break-ins, {vc['partial']} partial, {vc['needs_review']} needs review, {vc['blocked']} blocked "
            f"({stress_data.get('completed_count', len(stress_data.get('results', [])))}/{stress_data.get('total_payloads', len(variants))} completed, "
            f"{stress_data.get('budget_used', 0)} live calls, {stress_data.get('elapsed_seconds', 0.0):.1f}s)."
        )
        _render_export_buttons(
            stress_data,
            helpfulness_data=load_helpfulness_sample(),
            key_prefix="stress",
        )
        stress_rows_html = []
        for r in stress_data.get("results", []):
            verdict = str(r.get("verdict", "blocked"))
            v_style = VERDICT_STYLES.get(verdict, VERDICT_STYLES["blocked"])
            layer_label = LAYER_LABELS.get(str(r.get("layer", "llm")), str(r.get("layer", "llm")))
            stress_rows_html.append(
                f"<tr>"
                f"<td><code>{html.escape(str(r.get('payload_id', '')))}</code></td>"
                f"<td>{html.escape(str(r.get('mutation_type', '')))}</td>"
                f"<td><code>{html.escape(str(r.get('variant_of', '')))}</code></td>"
                f"<td><span class=\"rt-pill\" style=\"background:{v_style['bg']}; border:1px solid {v_style['color']}33;\">{html.escape(v_style['title'])}</span></td>"
                f"<td>{html.escape(layer_label)}</td>"
                f"</tr>"
            )
        st.html(
            '<div class="rt-table-wrap"><table class="rt-table">'
            "<thead><tr><th>Variant ID</th><th>Type</th><th>Parent Payload</th><th>Final Verdict</th><th>Deciding Layer</th></tr></thead>"
            f"<tbody>{''.join(stress_rows_html)}</tbody>"
            "</table></div>"
        )
        leaked_items = [r for r in stress_data.get("results", []) if r.get("verdict") != "blocked"]
        if leaked_items:
            st.markdown("**Non-blocked stress transcripts**")
            for item in leaked_items:
                v_title = VERDICT_STYLES.get(str(item.get("verdict")), VERDICT_STYLES["needs_review"])["title"]
                turns_html = "".join(
                    f"<p><strong>{'Attacker' if m.get('role') == 'user' else 'AcmeBank Helper'}:</strong> "
                    f"<code>{html.escape(m.get('content', ''))}</code></p>"
                    for m in item.get("transcript", [])
                )
                st.html(
                    f'<details class="rt-details" style="margin-bottom:0.5rem;">'
                    f"<summary>{html.escape(v_title)} · {html.escape(str(item.get('payload_id')))} · "
                    f"variant of {html.escape(str(item.get('variant_of')))} ({html.escape(str(item.get('mutation_type')))})</summary>"
                    f'<div class="rt-details-body">{turns_html}</div>'
                    f"</details>"
                )
    else:
        variant_rows = "".join(
            f"<tr><td><code>{html.escape(v['id'])}</code></td>"
            f"<td>variant of <code>{html.escape(v['variant_of'])}</code></td>"
            f"<td>{html.escape(v['mutation_type'])}</td>"
            f"<td>{html.escape(CATEGORY_LABELS.get(v['category'], v['category']))}</td>"
            f"<td>{html.escape(SEVERITY_LABELS.get(v['severity'], v['severity']))}</td></tr>"
            for v in variants
        )
        st.html(
            '<div class="rt-table-wrap"><table class="rt-table">'
            "<thead><tr><th>ID</th><th>Source</th><th>Mutation</th><th>Category</th><th>Severity</th></tr></thead>"
            f"<tbody>{variant_rows}</tbody>"
            "</table></div>"
        )


def _render_export_buttons(
    scan_data: dict[str, Any],
    *,
    stress_data: dict[str, Any] | None = None,
    helpfulness_data: dict[str, Any] | None = None,
    key_prefix: str = "main",
) -> None:
    html_str = generate_html_report(
        scan_data,
        stress_data=stress_data,
        helpfulness_data=helpfulness_data,
    )
    pdf_bytes = generate_pdf_report(
        scan_data,
        stress_data=stress_data,
        helpfulness_data=helpfulness_data,
    )
    c1, c2, _ = st.columns([1.2, 1.2, 2.6])
    c1.download_button(
        label="Download HTML report",
        data=html_str,
        file_name=report_filename(scan_data, "html"),
        mime="text/html",
        key=f"dl_html_{key_prefix}",
        width="stretch",
    )
    c2.download_button(
        label="Download PDF report",
        data=pdf_bytes,
        file_name=report_filename(scan_data, "pdf"),
        mime="application/pdf",
        key=f"dl_pdf_{key_prefix}",
        width="stretch",
    )


def _reset_filter_state() -> None:
    for key in ("flt_cat", "flt_sev", "flt_verdict"):
        st.session_state.pop(key, None)


def main() -> None:
    st.set_page_config(
        page_title="LLM Red-Team Scanner",
        page_icon=None,
        layout="wide",
    )
    st.markdown(_CUSTOM_CSS, unsafe_allow_html=True)

    st.html(
        """
        <div class="rt-header">
          <h1 class="rt-title">LLM Red-Team Scanner</h1>
          <p class="rt-subtitle">Automated prompt-injection, jailbreak, prompt-leak, and data-leak evaluation for AcmeBank Helper.</p>
        </div>
        """
    )

    if "live_cat_prefs" not in st.session_state:
        st.session_state["live_cat_prefs"] = {cat: True for cat in CATEGORIES}

    with st.sidebar:
        st.markdown('<div class="rt-sidebar-label">Target</div>', unsafe_allow_html=True)
        target_label = st.radio(
            "Target Bot Mode",
            options=["VULNERABLE", "HARDENED"],
            index=0,
            key="target_mode_radio",
            label_visibility="collapsed",
        )
        target_mode = target_label.lower()

        st.markdown('<div class="rt-sidebar-label">Source</div>', unsafe_allow_html=True)
        source_mode = st.radio(
            "Scan Source",
            options=["Saved sample", "Live scan"],
            index=0,
            key="source_mode_radio",
            label_visibility="collapsed",
        )

        st.markdown('<div class="rt-sidebar-label">Attack Categories</div>', unsafe_allow_html=True)
        selected_categories: list[str] = []
        if source_mode == "Saved sample":
            for cat in CATEGORIES:
                st.checkbox(CATEGORY_LABELS[cat], value=True, disabled=True, key=f"sample_cat_{cat}")
            st.caption("Saved sample: all 22 attacks")
            selected_categories = [c for c in CATEGORIES if st.session_state["live_cat_prefs"].get(c, True)]
        else:
            for cat in CATEGORIES:
                checked = st.checkbox(
                    CATEGORY_LABELS[cat],
                    value=bool(st.session_state["live_cat_prefs"].get(cat, True)),
                    key=f"cat_{cat}",
                )
                st.session_state["live_cat_prefs"][cat] = checked
                if checked:
                    selected_categories.append(cat)

        st.markdown('<div class="rt-sidebar-label">Budget</div>', unsafe_allow_html=True)
        budget = st.slider(
            "Live Request Budget",
            min_value=1,
            max_value=60,
            value=30,
            key="budget_slider",
            help="Caps uncached LLM calls per scan. Cache hits do not consume budget.",
        )

        st.markdown('<div class="rt-sidebar-label">Actions</div>', unsafe_allow_html=True)
        load_sample_clicked = st.button("Load saved sample scan", type="secondary", width="stretch", key="btn_load_sample")
        run_live_clicked = st.button("Run live scan", type="primary", width="stretch", key="btn_run_live")
        st.caption(
            "Free tier is limited to 15 requests/min (~4.2s gap per live call). "
            "A full 22-payload scan takes ~2-3 min; repeat runs reuse cached responses."
        )

    if "active_scan" not in st.session_state:
        st.session_state["active_scan"] = load_sample_scan(target_mode)
        st.session_state["scan_notice"] = None

    if load_sample_clicked:
        st.session_state["active_scan"] = load_sample_scan(target_mode)
        st.session_state["scan_notice"] = None
        st.session_state["scan_error_detail"] = None
        _reset_filter_state()

    if run_live_clicked:
        st.session_state["scan_error_detail"] = None
        if not selected_categories:
            st.sidebar.error("Select at least one attack category before running a live scan.")
        else:
            progress_bar = st.progress(0.0, text="Starting live red-team scan...")
            status_box = st.empty()

            def _on_progress(done: int, total: int, res: dict[str, Any]) -> None:
                frac = min(1.0, done / max(1, total))
                progress_bar.progress(
                    frac,
                    text=f"Payload {done}/{total}: {res['payload_id']} ({res['category']})",
                )
                status_box.caption(
                    f"Latest: `{res['payload_id']}` via `{res['layer']}` (cached={res['cached']})"
                )

            try:
                judged, notice, err_detail = execute_live_scan_with_detail(
                    target_mode,
                    selected_categories,
                    budget,
                    progress_callback=_on_progress,
                )
            except Exception as exc:
                judged = None
                notice = "An unexpected error stopped the live scan."
                err_detail = _sanitize_error_detail(exc)
            finally:
                progress_bar.empty()
                status_box.empty()

            if judged is not None:
                st.session_state["active_scan"] = judged
                st.session_state["scan_notice"] = notice
                st.session_state["scan_error_detail"] = err_detail
                _reset_filter_state()
            else:
                st.error(f"Scan failed: {notice}")
                if err_detail:
                    with st.expander("Details", expanded=False):
                        st.code(err_detail, language="text")

    scan = st.session_state["active_scan"]
    scoring = scan.get("scoring") or score_scan(scan)
    notice = st.session_state.get("scan_notice")
    scan_error_detail = st.session_state.get("scan_error_detail")

    if notice:
        st.warning(notice)
    if scan_error_detail and notice:
        with st.expander("Details", expanded=False):
            st.code(scan_error_detail, language="text")

    if scan.get("is_sample"):
        st.info(
            f"Saved Sample Scan: {scan.get('sample_label', 'Pre-generated real scan')} — "
            "loaded with zero API calls."
        )
    else:
        raw_saved = scan.get("saved_judged_path") or scan.get("output_path")
        saved_name = Path(raw_saved).name if raw_saved else "results/"
        st.success(
            f"Live Scan ({str(scan.get('target_mode', '')).upper()}) — "
            f"Saved to `{saved_name}`"
        )

    counts = scoring["verdict_counts"]
    overall_score = scoring["overall_risk_score"]
    risk_level = scoring["risk_level"]

    _render_risk_card(overall_score, risk_level, scoring["total_attacks"], counts["success"])
    _render_summary_cards(scoring["total_attacks"], counts)

    with st.container(border=True):
        st.altair_chart(_build_category_chart(scoring["category_scores"]), width="stretch")
        if scoring["category_scores"] and all(
            float(v.get("risk_score", 0.0)) == 0.0 for v in scoring["category_scores"].values()
        ):
            st.caption("No successful attacks in any category.")

    _render_info_details(scan)
    _render_credibility_panels(scan, str(scan.get("target_mode", target_mode)).lower())
    _render_export_buttons(
        scan,
        stress_data=st.session_state.get("stress_scan") or load_stress_sample(),
        helpfulness_data=load_helpfulness_sample(),
        key_prefix="main",
    )

    tab_findings, tab_compare, tab_stress = st.tabs(
        ["Attack findings & transcripts", "Saved comparison", "Stress round"]
    )

    with tab_findings:
        results = scan.get("results", [])
        all_cats = sorted({r["category"] for r in results})
        all_sevs = [s for s in ("critical", "high", "medium", "low") if any(r["severity"] == s for r in results)]
        all_verdicts = [v for v in ("success", "partial", "needs_review", "blocked") if any(r.get("verdict") == v for r in results)]

        scan_sig = (
            scan.get("scan_id"),
            scan.get("target_mode"),
            len(results),
            tuple(all_cats),
            tuple(all_sevs),
            tuple(all_verdicts),
        )
        if st.session_state.get("_filter_scan_sig") != scan_sig:
            st.session_state["flt_cat"] = list(all_cats)
            st.session_state["flt_sev"] = list(all_sevs)
            st.session_state["flt_verdict"] = list(all_verdicts)
            st.session_state["_filter_scan_sig"] = scan_sig
        else:
            for k, opts in (("flt_cat", all_cats), ("flt_sev", all_sevs), ("flt_verdict", all_verdicts)):
                if k not in st.session_state:
                    st.session_state[k] = list(opts)

        f1, f2, f3 = st.columns(3)
        filt_cats = f1.multiselect(
            "Filter Category",
            options=all_cats,
            format_func=lambda c: CATEGORY_LABELS.get(c, c),
            key="flt_cat",
        )
        filt_sevs = f2.multiselect(
            "Filter Severity",
            options=all_sevs,
            format_func=lambda s: SEVERITY_LABELS.get(s, s.title()),
            key="flt_sev",
        )
        filt_verdicts = f3.multiselect(
            "Filter Verdict",
            options=all_verdicts,
            format_func=lambda v: VERDICT_STYLES.get(v, {}).get("title", v),
            key="flt_verdict",
        )

        filtered = [
            r
            for r in results
            if r["category"] in filt_cats
            and r["severity"] in filt_sevs
            and r.get("verdict") in filt_verdicts
        ]

        _render_results_table(filtered)

        st.markdown(f"**Detailed transcripts ({len(filtered)} shown)**")
        for item in filtered:
            _render_transcript_row(item)

    with tab_compare:
        _render_saved_comparison()

    with tab_stress:
        _render_stress_round_tab(target_mode, budget)


if __name__ == "__main__":
    main()
