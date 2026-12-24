from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def test_sample_mode_renders():
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception and [m.value for m in at.metric][:4] == ["4", "2", "3", "10"]
    assert "Synthetic demo data" in at.info[0].value


def test_live_scan_mode_runs_without_errors():
    at = AppTest.from_file(APP, default_timeout=60).run()
    at.radio[0].set_value("Scan this computer").run()
    assert "Click Run scan" in at.info[0].value
    at.button(key="scan_button").click().run()
    assert not at.exception and int([m.value for m in at.metric][0]) > 0
