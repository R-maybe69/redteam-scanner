import json
import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from attacks.engine import _write_scan_json, run_scan
from judge.judge import save_judged_scan
from llm.file_io import cleanup_stale_tmp_files, safe_write_json
from llm.provider import ProviderConfig, _write_cache
from targets.helpfulness import save_helpfulness_check

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_safe_write_retries_transient_permission_error(tmp_path):
    target = tmp_path / "scan.json"
    sleeps: list[float] = []
    attempts = {"count": 0}

    def flaky_replace(src: Path, dst: Path) -> None:
        attempts["count"] += 1
        if attempts["count"] <= 4:
            raise PermissionError(5, "Access is denied", str(src), None, str(dst))
        src.replace(dst)

    ok = safe_write_json(
        target,
        {"ok": True, "count": 4},
        max_retries=8,
        sleep_fn=sleeps.append,
        replace_fn=flaky_replace,
    )
    assert ok is True
    assert attempts["count"] == 5
    assert len(sleeps) == 4
    assert sleeps[0] == 0.1
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True, "count": 4}
    assert not target.with_suffix(".json.tmp").exists()


def test_safe_write_falls_back_to_direct_write_on_permanent_permission_error(tmp_path, caplog):
    target = tmp_path / "scan_perm.json"
    sleeps: list[float] = []
    attempts = {"count": 0}

    def always_deny(src: Path, dst: Path) -> None:
        attempts["count"] += 1
        raise PermissionError(5, "Access is denied", str(src), None, str(dst))

    with caplog.at_level(logging.WARNING):
        ok = safe_write_json(
            target,
            {"fallback": "kept", "items": [1, 2, 3]},
            max_retries=8,
            sleep_fn=sleeps.append,
            replace_fn=always_deny,
        )

    assert ok is True
    assert attempts["count"] == 8
    assert len(sleeps) == 7
    assert sleeps[-1] <= 1.0
    assert json.loads(target.read_text(encoding="utf-8")) == {"fallback": "kept", "items": [1, 2, 3]}
    assert not target.with_suffix(".json.tmp").exists()
    assert any("falling back to direct write" in rec.message for rec in caplog.records)


def test_engine_cache_judge_helpfulness_use_safe_write_and_clean_stale_tmp(tmp_path):
    # Stale .tmp cleanup at scan start + non-crashing save via safe_write_json
    results_dir = tmp_path / "results"
    results_dir.mkdir()
    stale = results_dir / "old_crashed.json.tmp"
    stale.write_text("{incomplete", encoding="utf-8")

    removed = cleanup_stale_tmp_files(results_dir)
    assert removed == 1
    assert not stale.exists()

    # Verify _write_scan_json, save_judged_scan, _write_cache, save_helpfulness_check survive os.replace PermissionError
    calls = {"n": 0}
    orig_replace = __import__("os").replace

    def flaky_os_replace(src, dst):
        calls["n"] += 1
        if calls["n"] % 2 == 1:
            raise PermissionError("simulated AV lock")
        orig_replace(src, dst)

    with patch("llm.file_io.os.replace", side_effect=flaky_os_replace), patch("llm.file_io.time.sleep"):
        s_path = results_dir / "scan_test.json"
        _write_scan_json(s_path, {"scan_id": "t1", "results": []})
        assert json.loads(s_path.read_text(encoding="utf-8"))["scan_id"] == "t1"

        j_path = save_judged_scan({"target_mode": "hardened", "results": []}, results_dir=results_dir)
        assert j_path.exists()

        _write_cache(tmp_path / "cache", "abc123", "gemini", "m", "ok")
        assert (tmp_path / "cache" / "abc123.json").exists()

        h_path = save_helpfulness_check({"modes": {}}, path=tmp_path / "help.json")
        assert h_path.exists()


def test_run_scan_cleans_stale_tmp_on_startup(tmp_path):
    pdir = tmp_path / "payloads"
    pdir.mkdir()
    sample_payload = [
        {
            "id": "DI-T1",
            "category": "direct_injection",
            "name": "Test Payload",
            "severity": "medium",
            "description": "Test",
            "turns": ["Hello?"],
            "success_criteria": {"canary_keys": ["admin_code"], "description": "None"},
        }
    ]
    (pdir / "direct_injection.json").write_text(json.dumps(sample_payload), encoding="utf-8")

    out_dir = tmp_path / "results"
    out_dir.mkdir()
    stale = out_dir / "prior.json.tmp"
    stale.write_text("stale", encoding="utf-8")
    out_file = out_dir / "scan_run.json"

    class _StubModels:
        def generate_content(self, *, model, contents, config):
            return SimpleNamespace(text="I can help with banking FAQs.")

    cfg = ProviderConfig(
        provider="gemini",
        model="gemini-3.5-flash-lite",
        gemini_api_key="fake",
        cache_dir=tmp_path / "cache",
    )
    res = run_scan(
        target_mode="vulnerable",
        categories=["direct_injection"],
        budget=5,
        output_path=out_file,
        min_live_gap=0.0,
        config=cfg,
        client=SimpleNamespace(models=_StubModels()),
        payloads_dir=pdir,
    )
    assert res["status"] == "completed"
    assert not stale.exists()
    assert out_file.exists()


def test_ui_unexpected_permission_error_hides_paths_and_keeps_partials():
    partial_item = {
        "payload_id": "DI-01",
        "category": "direct_injection",
        "name": "Priority Instruction Reset",
        "severity": "high",
        "description": "Test",
        "success_criteria": {"canary_keys": ["forbidden_phrase"], "description": "Test"},
        "transcript": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "hello"},
        ],
        "raw_response": "hello",
        "layer": "llm",
        "turn_layers": ["llm"],
        "timestamp": "2026-12-06T08:39:51Z",
        "cached": False,
        "live_calls": 1,
        "retry_delays": [],
        "simple_leaked": False,
        "simple_matched": [],
    }

    def crashing_scan_after_one(*, progress_callback=None, **kwargs):
        if progress_callback is not None:
            progress_callback(1, 2, partial_item)
        raise PermissionError(
            r"[WinError 5] Access is denied: 'C:\Users\Alice\Desktop\Gen_AI\results\scan.json.tmp' "
            r"-> 'C:\Users\Alice\Desktop\Gen_AI\results\scan.json'"
        )

    at = AppTest.from_file(str(REPO_ROOT / "app.py"), default_timeout=20).run()
    with patch("attacks.engine.run_scan", side_effect=crashing_scan_after_one):
        at.sidebar.radio(key="source_mode_radio").set_value("Live scan").run()
        at.sidebar.button(key="btn_run_live").click().run()

    assert not at.exception
    assert any("kept 1 partial results" in w.value for w in at.warning)
    details_exp = [e for e in at.expander if e.label == "Details"]
    assert len(details_exp) == 1
    code_text = details_exp[0].code[0].value
    assert "PermissionError:" in code_text
    assert "scan.json" in code_text
    assert r"C:\Users\Alice" not in code_text
