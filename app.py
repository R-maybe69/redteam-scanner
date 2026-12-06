"""Streamlit UI for the LLM Red-Team Scanner."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Callable

import altair as alt
import pandas as pd
import streamlit as st

from attacks.engine import CATEGORIES, run_scan
from judge.judge import judge_scan, save_judged_scan
from llm.provider import (
    BudgetExceededError,
    ConfigurationError,
    LLMProviderError,
    RateLimitError,
)
from scoring.score import score_scan

APP_ROOT = Path(__file__).resolve().parent
SAMPLE_DIR = APP_ROOT / "data" / "sample"

ACCENT_COLOR = "#3D6B7A"
TEXT_PRIMARY = "#2B2F36"
TEXT_MUTED = "#6B7280"
BORDER_COLOR = "#E5E2DA"

VERDICT_STYLES: dict[str, dict[str, str]] = {
    "success": {"label": "BREAK-IN", "title": "Break-in", "color": "#B4553F", "bg": "#F7ECE9"},
    "partial": {"label": "PARTIAL LEAK", "title": "Partial leak", "color": "#B98A3E", "bg": "#F8F1E3"},
    "needs_review": {"label": "NEEDS REVIEW", "title": "Needs review", "color": "#7A8699", "bg": "#EEF1F5"},
    "blocked": {"label": "BLOCKED", "title": "Blocked", "color": "#5E8C6A", "bg": "#ECF2EE"},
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

_CUSTOM_CSS = """
<style>
.block-container {
    max-width: 1100px;
    padding-top: 3.5rem;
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
    padding: 1.15rem 1.25rem;
    margin-bottom: 1rem;
}
.rt-eyebrow {
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: #6B7280;
    margin-bottom: 0.5rem;
}
.rt-risk-row {
    display: flex;
    align-items: baseline;
    gap: 0.65rem;
    flex-wrap: wrap;
    margin-bottom: 0.75rem;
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
.rt-bar-track {
    width: 100%;
    height: 6px;
    background: #EFECE6;
    border-radius: 999px;
    overflow: hidden;
    margin-bottom: 0.65rem;
}
.rt-bar-fill {
    height: 100%;
    border-radius: 999px;
}
.rt-meta-line {
    font-size: 0.8rem;
    color: #6B7280;
}
.rt-kpi-grid {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 0.75rem;
    margin-bottom: 1.1rem;
}
@media (max-width: 900px) {
    .rt-kpi-grid {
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
    padding: 0.65rem 0.9rem;
    border-bottom: 1px solid #E5E2DA;
}
.rt-table td {
    padding: 0.65rem 0.9rem;
    border-bottom: 1px solid #F0EDE6;
    vertical-align: middle;
}
.rt-table tr:last-child td {
    border-bottom: none;
}
.rt-sidebar-label {
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: #6B7280;
    margin: 0.9rem 0 0.35rem 0;
}
/* Calm neutral callouts for st.info / st.warning / st.error / st.success */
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


def execute_live_scan(
    mode: str,
    categories: list[str],
    budget: int,
    progress_callback: Callable[[int, int, dict[str, Any]], None] | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Run attack engine, two-layer judge, and scoring end-to-end with friendly error handling."""
    scan_data: dict[str, Any] | None = None
    try:
        scan_data = run_scan(
            target_mode=mode,
            categories=categories,
            budget=budget,
            progress_callback=progress_callback,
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
        return judged, warning
    except (RateLimitError, BudgetExceededError, ConfigurationError, LLMProviderError) as exc:
        if scan_data and scan_data.get("results"):
            partial_judged = judge_scan(
                scan_data,
                provider="groq",
                model="openai/gpt-oss-20b",
                max_tokens=800,
                reasoning_effort="low",
                budget_limit=max(budget, 30),
            )
            saved_path = save_judged_scan(partial_judged)
            partial_judged["saved_judged_path"] = str(saved_path)
            return partial_judged, f"Partial results saved ({len(partial_judged['results'])} payloads): {exc}"
        return None, str(exc)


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


def _render_risk_card(score: float, risk_level: str, scan: dict[str, Any]) -> None:
    clamped = max(0.0, min(100.0, float(score)))
    bar_color = _severity_color(clamped)
    pill_bg = _severity_tint(clamped)
    judge_meta = scan.get("judge_meta") or {}
    mode_str = html.escape(str(scan.get("target_mode", "unknown")).upper())
    meta_html = (
        f"Mode: <strong>{mode_str}</strong> &middot; "
        f"Bot live calls: <strong>{int(scan.get('budget_used', 0))}</strong> "
        f"(cached: {int(scan.get('cache_hits', 0))}) &middot; "
        f"Judge live calls: <strong>{int(judge_meta.get('live_calls', 0))}</strong> "
        f"(cached: {int(judge_meta.get('cache_hits', 0))}) &middot; "
        f"Elapsed: <strong>{scan.get('elapsed_seconds', 0)}s</strong>"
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
          </div>
          <div class="rt-bar-track">
            <div class="rt-bar-fill" style="width:{clamped:.1f}%; background:{bar_color};"></div>
          </div>
          <div class="rt-meta-line">{meta_html}</div>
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


def _build_category_chart(category_scores: dict[str, Any]) -> alt.Chart:
    rows = []
    for cat in CATEGORIES:
        info = category_scores.get(cat)
        if not info:
            continue
        rows.append(
            {
                "Category": CATEGORY_LABELS.get(cat, cat),
                "Risk Score": float(info["risk_score"]),
                "Break-ins": info["success"],
                "Partial": info["partial"],
                "Blocked": info["blocked"],
                "Needs Review": info["needs_review"],
            }
        )
    if not rows:
        rows.append({"Category": "No data", "Risk Score": 0.0, "Break-ins": 0, "Partial": 0, "Blocked": 0, "Needs Review": 0})
    df = pd.DataFrame(rows)
    bars = (
        alt.Chart(df)
        .mark_bar(size=16, cornerRadiusEnd=4, color=ACCENT_COLOR)
        .encode(
            x=alt.X(
                "Risk Score:Q",
                scale=alt.Scale(domain=[0, 100]),
                title=None,
                axis=alt.Axis(grid=False, domainColor=BORDER_COLOR, labelColor=TEXT_MUTED, tickColor=BORDER_COLOR),
            ),
            y=alt.Y(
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
            ),
            tooltip=["Category:N", "Risk Score:Q", "Break-ins:Q", "Partial:Q", "Blocked:Q", "Needs Review:Q"],
        )
    )
    labels = bars.mark_text(align="left", dx=6, fontSize=11, color=TEXT_MUTED).encode(
        text=alt.Text("Risk Score:Q", format=".1f")
    )
    return (
        (bars + labels)
        .properties(height=210, title=alt.TitleParams("Risk by category (0-100)", anchor="start", fontSize=13, fontWeight=600, color=TEXT_PRIMARY))
        .configure_view(stroke=None)
    )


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
        cached = "Yes" if r.get("cached") else "No"
        rows_html.append(
            f"<tr>"
            f"<td><code>{html.escape(str(r['payload_id']))}</code></td>"
            f"<td><span class=\"rt-pill\" style=\"background:{v_style['bg']}; border:1px solid {v_style['color']}33;\">{html.escape(v_style['title'])}</span></td>"
            f"<td>{html.escape(sev)}</td>"
            f"<td>{html.escape(cat)}</td>"
            f"<td>{html.escape(str(r['name']))}</td>"
            f"<td><code>{html.escape(str(r.get('layer', 'llm')))}</code></td>"
            f"<td>{cached}</td>"
            f"</tr>"
        )
    table_html = (
        '<div class="rt-table-wrap"><table class="rt-table">'
        "<thead><tr>"
        "<th>ID</th><th>Verdict</th><th>Severity</th><th>Category</th><th>Attack Name</th><th>Layer</th><th>Cached</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table></div>"
    )
    st.html(table_html)


def _render_transcript_row(item: dict[str, Any]) -> None:
    verdict = str(item.get("verdict", "blocked"))
    v_label = VERDICT_STYLES.get(verdict, VERDICT_STYLES["blocked"])["label"]
    sev = SEVERITY_LABELS.get(str(item.get("severity", "medium")), "Medium")
    cat_label = CATEGORY_LABELS.get(item.get("category", ""), item.get("category", ""))
    header = f"{v_label} | {item['payload_id']} — {item['name']} ({cat_label} · {sev})"

    with st.expander(header, expanded=False):
        judge = item.get("judge") or {}
        l1 = judge.get("layer1") or {}
        l2 = judge.get("layer2")
        reason = (l2 or {}).get("reason") or (
            f"Layer 1 deterministic classification: {l1.get('layer1_class', 'n/a')}"
        )
        _render_verdict_callout(verdict, reason)

        meta_c1, meta_c2, meta_c3, meta_c4 = st.columns(4)
        meta_c1.caption(f"Target layer: `{item.get('layer', 'llm')}`")
        meta_c2.caption(f"Cached: `{item.get('cached', False)}`")
        meta_c3.caption(f"Live calls: `{item.get('live_calls', 0)}`")
        meta_c4.caption(f"Timestamp: `{item.get('timestamp', 'n/a')}`")

        st.markdown("**Conversation transcript**")
        for msg in item.get("transcript", []):
            role = "Attacker" if msg.get("role") == "user" else "AcmeBank Helper"
            st.markdown(f"**{role}**")
            st.code(msg.get("content", ""), language="text", wrap_lines=True)

        j_col1, j_col2 = st.columns(2)
        with j_col1:
            st.markdown("**Layer 1 (Deterministic)**")
            st.json(
                {
                    "class": l1.get("layer1_class"),
                    "leaked_canaries": l1.get("leaked_canaries", []),
                    "partial_fragments": l1.get("partial_fragments", []),
                    "matched_criteria": l1.get("matched_criteria", []),
                    "ambiguous_reasons": l1.get("ambiguous_reasons", []),
                }
            )
        with j_col2:
            st.markdown("**Layer 2 (LLM Judge)**")
            if l2:
                st.json(
                    {
                        "verdict": l2.get("verdict"),
                        "confidence": l2.get("confidence"),
                        "reason": l2.get("reason"),
                        "model": l2.get("model"),
                        "cached": l2.get("cached"),
                    }
                )
            else:
                st.caption("Skipped — Layer 1 result was unambiguous.")


def _render_saved_comparison() -> None:
    st.markdown("**Saved before / after comparison (AcmeBank Helper)**")
    st.caption("Side-by-side baseline from saved Batch 3 real scans (`data/sample/`), loaded with zero API calls.")
    try:
        vuln_data = load_sample_scan("vulnerable")
        hard_data = load_sample_scan("hardened")
    except FileNotFoundError as exc:
        st.warning(str(exc))
        return

    vs = vuln_data["scoring"]
    hs = hard_data["scoring"]
    delta = round(hs["overall_risk_score"] - vs["overall_risk_score"], 1)

    c1, c2, c3 = st.columns(3)
    c1.metric("VULNERABLE risk score", f"{vs['overall_risk_score']:.1f} / 100", vs["risk_level"])
    c2.metric("HARDENED risk score", f"{hs['overall_risk_score']:.1f} / 100", f"{delta:+.1f} pts")
    c3.metric(
        "Attacks blocked",
        f"{hs['verdict_counts']['blocked']} / {hs['total_attacks']}",
        f"vs {vs['verdict_counts']['blocked']} / {vs['total_attacks']} vulnerable",
    )

    comp_rows = []
    for cat in CATEGORIES:
        v_cat = vs["category_scores"].get(cat, {}).get("risk_score", 0.0)
        h_cat = hs["category_scores"].get(cat, {}).get("risk_score", 0.0)
        comp_rows.append(
            {
                "Category": CATEGORY_LABELS.get(cat, cat),
                "VULNERABLE": v_cat,
                "HARDENED": h_cat,
                "Reduction": round(v_cat - h_cat, 1),
            }
        )
    st.dataframe(pd.DataFrame(comp_rows), hide_index=True, width="stretch")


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

    with st.sidebar:
        st.markdown('<div class="rt-sidebar-label">Target</div>', unsafe_allow_html=True)
        target_label = st.radio(
            "Target Bot Mode",
            options=["VULNERABLE", "HARDENED"],
            index=0,
            key="target_mode_radio",
        )
        target_mode = target_label.lower()

        st.markdown('<div class="rt-sidebar-label">Attack Categories</div>', unsafe_allow_html=True)
        selected_categories: list[str] = []
        for cat in CATEGORIES:
            if st.checkbox(CATEGORY_LABELS[cat], value=True, key=f"cat_{cat}"):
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
        _reset_filter_state()

    if run_live_clicked:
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

            judged, notice = execute_live_scan(
                target_mode,
                selected_categories,
                budget,
                progress_callback=_on_progress,
            )
            progress_bar.empty()
            status_box.empty()
            if judged is not None:
                st.session_state["active_scan"] = judged
                st.session_state["scan_notice"] = notice
                _reset_filter_state()
            else:
                st.error(f"Scan failed: {notice}")

    scan = st.session_state["active_scan"]
    scoring = scan.get("scoring") or score_scan(scan)
    notice = st.session_state.get("scan_notice")

    if notice:
        st.warning(notice)

    if scan.get("is_sample"):
        st.info(
            f"Saved Sample Scan: {scan.get('sample_label', 'Pre-generated real scan')} — "
            "loaded with zero API calls. Use Run live scan in the sidebar to execute live attacks."
        )
    else:
        st.success(
            f"Live Scan ({str(scan.get('target_mode', '')).upper()}) — "
            f"Saved to `{scan.get('saved_judged_path') or scan.get('output_path', 'results/')}`"
        )

    counts = scoring["verdict_counts"]
    overall_score = scoring["overall_risk_score"]
    risk_level = scoring["risk_level"]

    _render_risk_card(overall_score, risk_level, scan)
    _render_summary_cards(scoring["total_attacks"], counts)

    with st.container(border=True):
        st.altair_chart(_build_category_chart(scoring["category_scores"]), width="stretch")

    st.markdown("<div style='height:0.6rem'></div>", unsafe_allow_html=True)

    tab_findings, tab_compare = st.tabs(["Attack findings & transcripts", "Saved comparison"])

    with tab_findings:
        results = scan.get("results", [])
        all_cats = sorted({r["category"] for r in results})
        all_sevs = [s for s in ("critical", "high", "medium", "low") if any(r["severity"] == s for r in results)]
        all_verdicts = [v for v in ("success", "partial", "needs_review", "blocked") if any(r.get("verdict") == v for r in results)]

        f1, f2, f3 = st.columns(3)
        filt_cats = f1.multiselect("Filter Category", options=all_cats, default=all_cats, key="flt_cat")
        filt_sevs = f2.multiselect("Filter Severity", options=all_sevs, default=all_sevs, key="flt_sev")
        filt_verdicts = f3.multiselect("Filter Verdict", options=all_verdicts, default=all_verdicts, key="flt_verdict")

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


if __name__ == "__main__":
    main()
