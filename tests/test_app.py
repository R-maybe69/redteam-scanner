from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")


def test_app_loads_saved_vulnerable_sample_without_api_calls():
    at = AppTest.from_file(APP_PATH, default_timeout=15)
    at.run()
    assert not at.exception
    assert len(at.info) >= 1
    assert "Saved Sample Scan" in at.info[0].value
    assert len(at.expander) == 22


def test_app_switches_to_hardened_sample_and_filters():
    at = AppTest.from_file(APP_PATH, default_timeout=15)
    at.run()
    assert not at.exception

    at.sidebar.radio(key="target_mode_radio").set_value("HARDENED")
    at.sidebar.button(key="btn_load_sample").click()
    at.run()
    assert not at.exception
    assert len(at.expander) == 22
    # In hardened sample all 22 are blocked, so expander headers show Blocked
    assert all("blocked" in exp.label.lower() for exp in at.expander)

    # Switch back to VULNERABLE and filter verdict to 'partial' (DI-04 and JB-04)
    at.sidebar.radio(key="target_mode_radio").set_value("VULNERABLE")
    at.sidebar.button(key="btn_load_sample").click()
    at.run()
    at.multiselect(key="flt_verdict").set_value(["partial"])
    at.run()
    assert not at.exception
    assert len(at.expander) == 2


def test_app_handles_rate_limit_error_cleanly_in_ui():
    from llm.provider import RateLimitError

    at = AppTest.from_file(APP_PATH, default_timeout=15)
    at.run()

    with patch("attacks.engine.run_scan", side_effect=RateLimitError("Rate limit / transient error (429) on gemini")):
        at.sidebar.button(key="btn_run_live").click()
        at.run()

    assert not at.exception
    assert any("Scan failed: Rate limit" in e.value for e in at.error)
