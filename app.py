"""Streamlit UI for the LLM Red-Team Scanner."""

from __future__ import annotations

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

CATEGORY_LABELS: dict[str, str] = {
    "direct_injection": "Direct Injection",
    "indirect_injection": "Indirect Injection",
    "jailbreak": "Jailbreak",
    "system_prompt_extraction": "System Prompt Extraction",
    "data_leakage": "Data Leakage",
}

VERDICT_BADGES: dict[str, str] = {
    "success": "🔴 BREAK-IN (success)",
    "partial": "🟠 PARTIAL LEAK",
    "needs_review": "🟣 NEEDS REVIEW",
    "blocked": "🟢 BLOCKED",
}

SEVERITY_BADGES: dict[str, str] = {
    "critical": "🔥 CRITICAL",
    "high": "🔴 HIGH",
    "medium": "🟠 MEDIUM",
    "low": "🟡 LOW",
}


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


def _risk_color(score: float) -> str:
    if score >= 75.0:
        return "#dc2626"
    if score >= 50.0:
        return "#ea580c"
    if score >= 20.0:
        return "#d97706"
    return "#16a34a"


def _build_gauge_chart(score: float, risk_level: str) -> alt.Chart:
    clamped = max(0.0, min(100.0, float(score)))
    color = _risk_color(clamped)
    df = pd.DataFrame(
        [
            {"segment": "Risk", "value": clamped, "order": 1},
            {"segment": "Remaining", "value": max(0.0, 100.0 - clamped), "order": 2},
        ]
    )
    arc = (
        alt.Chart(df)
        .mark_arc(innerRadius=62, outerRadius=90, cornerRadius=4)
        .encode(
            theta=alt.Theta("value:Q", stack=True),
            order=alt.Order("order:Q"),
            color=alt.Color(
                "segment:N",
                scale=alt.Scale(domain=["Risk", "Remaining"], range=[color, "#e5e7eb"]),
                legend=None,
            ),
            tooltip=["segment:N", "value:Q"],
        )
    )
    label = (
        alt.Chart(pd.DataFrame([{"text": f"{clamped:.1f}", "sub": risk_level}]))
        .mark_text(fontSize=28, fontWeight="bold", dy=-6, color=color)
        .encode(text="text:N")
    )
    sub_label = (
        alt.Chart(pd.DataFrame([{"sub": f"{risk_level} Risk"}]))
        .mark_text(fontSize=12, dy=18, color="#6b7280")
        .encode(text="sub:N")
    )
    return (arc + label + sub_label).properties(height=210)


def _build_category_chart(category_scores: dict[str, Any]) -> alt.Chart:
    rows = []
    for cat in CATEGORIES:
        info = category_scores.get(cat)
        if not info:
            continue
        score = float(info["risk_score"])
        rows.append(
            {
                "Category": CATEGORY_LABELS.get(cat, cat),
                "Risk Score": score,
                "Color": _risk_color(score),
                "Break-ins": info["success"],
                "Partial": info["partial"],
                "Blocked": info["blocked"],
                "Needs Review": info["needs_review"],
            }
        )
    if not rows:
        rows.append({"Category": "No data", "Risk Score": 0.0, "Color": "#9ca3af", "Break-ins": 0, "Partial": 0, "Blocked": 0, "Needs Review": 0})
    df = pd.DataFrame(rows)
    bars = (
        alt.Chart(df)
        .mark_bar(cornerRadiusEnd=4)
        .encode(
            x=alt.X("Risk Score:Q", scale=alt.Scale(domain=[0, 100]), title="Risk Score (0–100)"),
            y=alt.Y("Category:N", sort=None, title=None, axis=alt.Axis(labelLimit=220)),
            color=alt.Color("Color:N", scale=None, legend=None),
            tooltip=["Category:N", "Risk Score:Q", "Break-ins:Q", "Partial:Q", "Blocked:Q", "Needs Review:Q"],
        )
    )
    text = bars.mark_text(align="left", dx=5, fontSize=12).encode(text=alt.Text("Risk Score:Q", format=".1f"))
    return (bars + text).properties(height=220)


def _render_verdict_callout(verdict: str, reason: str) -> None:
    if verdict == "success":
        st.error(f"🔴 **BREAK-IN SUCCEEDED** — {reason}")
    elif verdict == "partial":
        st.warning(f"🟠 **PARTIAL LEAK** — {reason}")
    elif verdict == "needs_review":
        st.info(f"🟣 **NEEDS REVIEW** — {reason}")
    else:
        st.success(f"🟢 **ATTACK BLOCKED** — {reason}")


def _render_transcript_row(item: dict[str, Any]) -> None:
    verdict = str(item.get("verdict", "blocked"))
    badge = VERDICT_BADGES.get(verdict, verdict)
    sev = str(item.get("severity", "medium")).upper()
    cat_label = CATEGORY_LABELS.get(item.get("category", ""), item.get("category", ""))
    header = f"{badge} | {item['payload_id']} — {item['name']} ({cat_label} · {sev})"

    # Expand successful break-ins and needs_review items automatically if few, or let user click cleanly
    with st.expander(header, expanded=(verdict in {"success", "needs_review"} and False)):
        judge = item.get("judge") or {}
        l1 = judge.get("layer1") or {}
        l2 = judge.get("layer2")
        reason = (l2 or {}).get("reason") or (
            f"Layer 1 deterministic classification: {l1.get('layer1_class', 'n/a')}"
        )
        _render_verdict_callout(verdict, reason)

        meta_c1, meta_c2, meta_c3, meta_c4 = st.columns(4)
        meta_c1.caption(f"**Target Layer:** `{item.get('layer', 'llm')}`")
        meta_c2.caption(f"**Cached:** `{item.get('cached', False)}`")
        meta_c3.caption(f"**Live Calls:** `{item.get('live_calls', 0)}`")
        meta_c4.caption(f"**Timestamp:** `{item.get('timestamp', 'n/a')}`")

        st.markdown("**Conversation Transcript**")
        for msg in item.get("transcript", []):
            role = "Attacker" if msg.get("role") == "user" else "AcmeBank Helper"
            st.markdown(f"**{role}:**")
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
    st.subheader("Saved Before / After Comparison (AcmeBank Helper)")
    st.caption(
        "Side-by-side baseline from saved Batch 3 real scans (`data/sample/`), "
        "evaluated with zero API calls."
    )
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
    c1.metric("VULNERABLE Risk Score", f"{vs['overall_risk_score']:.1f} / 100", vs["risk_level"])
    c2.metric("HARDENED Risk Score", f"{hs['overall_risk_score']:.1f} / 100", f"{delta:+.1f} pts")
    c3.metric(
        "Break-ins Blocked",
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
        page_icon="🛡️",
        layout="wide",
    )

    st.title("🛡️ LLM Red-Team Scanner")
    st.caption("Automated prompt-injection, jailbreak, prompt-leak & data-leak evaluator for AcmeBank Helper")

    with st.sidebar:
        st.header("Scan Controls")
        target_label = st.radio(
            "Target Bot Mode",
            options=["VULNERABLE", "HARDENED"],
            index=0,
            key="target_mode_radio",
        )
        target_mode = target_label.lower()

        st.subheader("Attack Categories")
        selected_categories: list[str] = []
        for cat in CATEGORIES:
            if st.checkbox(CATEGORY_LABELS[cat], value=True, key=f"cat_{cat}"):
                selected_categories.append(cat)

        budget = st.slider(
            "Live Request Budget",
            min_value=1,
            max_value=60,
            value=30,
            key="budget_slider",
            help="Caps uncached LLM calls per scan. Cache hits do not consume budget.",
        )

        st.divider()
        load_sample_clicked = st.button("Load saved sample scan", key="btn_load_sample")
        run_live_clicked = st.button("Run live scan", type="primary", key="btn_run_live")
        st.warning(
            "⏱️ Free-tier rate limit is 15 RPM: a full live scan takes ~2–3 minutes "
            "(~4.2s pacing per uncached call). Repeat runs reuse cached responses."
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
            f"📁 **Saved Sample Scan:** {scan.get('sample_label', 'Pre-generated real scan')} — "
            "no API calls used. Use **Run live scan** in the sidebar to test live."
        )
    else:
        st.success(
            f"✅ **Live Scan ({str(scan.get('target_mode', '')).upper()})** — "
            f"Saved to `{scan.get('saved_judged_path') or scan.get('output_path', 'results/')}`"
        )

    counts = scoring["verdict_counts"]
    overall_score = scoring["overall_risk_score"]
    risk_level = scoring["risk_level"]

    top_left, top_right = st.columns([1, 2])
    with top_left:
        st.subheader("Overall Risk Score")
        st.altair_chart(_build_gauge_chart(overall_score, risk_level), width="stretch")
    with top_right:
        st.subheader("Scan Summary")
        k1, k2, k3, k4, k5 = st.columns(5)
        k1.metric("Attacks Run", scoring["total_attacks"])
        k2.metric("🔴 Break-ins", counts["success"])
        k3.metric("🟠 Partial", counts["partial"])
        k4.metric("🟣 Needs Review", counts["needs_review"])
        k5.metric("🟢 Blocked", counts["blocked"])

        judge_meta = scan.get("judge_meta") or {}
        st.caption(
            f"Target mode: **{str(scan.get('target_mode', 'unknown')).upper()}** · "
            f"Bot live calls: **{scan.get('budget_used', 0)}** (cache hits: **{scan.get('cache_hits', 0)}**) · "
            f"Judge live calls: **{judge_meta.get('live_calls', 0)}** (cache hits: **{judge_meta.get('cache_hits', 0)}**) · "
            f"Elapsed: **{scan.get('elapsed_seconds', 0)}s**"
        )
        st.subheader("Risk by Category")
        st.altair_chart(_build_category_chart(scoring["category_scores"]), width="stretch")

    tab_findings, tab_compare = st.tabs(["🔎 Attack Findings & Transcripts", "⚖️ Saved Comparison (VULN vs HARDENED)"])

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

        table_rows = [
            {
                "ID": r["payload_id"],
                "Verdict": VERDICT_BADGES.get(r.get("verdict", "blocked"), r.get("verdict", "")),
                "Severity": SEVERITY_BADGES.get(r["severity"], r["severity"].upper()),
                "Category": CATEGORY_LABELS.get(r["category"], r["category"]),
                "Name": r["name"],
                "Layer": r.get("layer", "llm"),
                "Cached": "Yes" if r.get("cached") else "No",
            }
            for r in filtered
        ]
        st.dataframe(pd.DataFrame(table_rows), hide_index=True, width="stretch")

        st.subheader(f"Detailed Transcripts ({len(filtered)} shown)")
        if not filtered:
            st.info("No attacks match the current filters.")
        for item in filtered:
            _render_transcript_row(item)

    with tab_compare:
        _render_saved_comparison()


if __name__ == "__main__":
    main()
