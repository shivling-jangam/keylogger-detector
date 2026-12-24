import json
import plistlib
from pathlib import Path

import pytest

from app.scanner import compare_to_baseline, finding_keys, save_baseline, scan_system
from tests.test_collectors import make_tcc

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "sample_report.json"
PROCS = [
    {"pid": 1, "name": "Safari", "exe": "/Applications/Safari.app/Contents/MacOS/Safari", "cmdline": [], "cwd": "/"},
    {"pid": 2, "name": "python3", "exe": "/usr/bin/python3", "cwd": "/tmp", "cmdline": ["python3", "/tmp/cap.py"]},
    {"pid": 3, "name": "RefogMonitor", "exe": "/Users/me/.h/RefogMonitor", "cmdline": [], "cwd": "/"},
]


def scan(tmp_path, **kw):
    kw.setdefault("launch_dirs", [tmp_path / "none"])
    kw.setdefault("tcc_dbs", [tmp_path / "none.db"])
    kw.setdefault("check_signatures", False)
    return scan_system(processes=PROCS, script_reader=lambda p: "import pynput" if p == "/tmp/cap.py" else None, **kw)


def test_scan_combines_all_sources(tmp_path):
    launch = tmp_path / "LA"
    launch.mkdir()
    (launch / "a.plist").write_bytes(plistlib.dumps({"Label": "com.x.up", "ProgramArguments": ["/tmp/up"]}))
    make_tcc(tmp_path / "TCC.db")
    report = scan(tmp_path, launch_dirs=[launch], tcc_dbs=[tmp_path / "TCC.db"])
    found = {f["id"] for f in report["findings"]}
    assert {"proc_input_api_script", "proc_monitoring_name", "proc_hidden_location", "proc_multiple_indicators",
            "launch_suspicious_location", "launch_target_missing", "tcc_input_monitoring", "tcc_accessibility"} <= found
    assert report["summary"]["processes_scanned"] == 3 and report["summary"]["launch_items"] == 1
    assert report["summary"]["permissions_reviewed"] == 2 and report["tcc"]["status"] == "ok"
    severities = [f["severity"] for f in report["findings"]]
    assert severities == sorted(severities, key=["high", "medium", "low", "info"].index)
    assert report["summary"]["findings"] == len(report["findings"]) and "cannot prove" in report["interpretation"]


def test_clean_system_reports_nothing(tmp_path):
    report = scan_system(processes=PROCS[:1], launch_dirs=[tmp_path], tcc_dbs=[tmp_path / "x.db"], check_signatures=False)
    assert report["findings"] == [] and report["tcc"]["status"] == "unsupported"


def test_allowlist_suppresses_but_reports_what_was_hidden(tmp_path):
    report = scan(tmp_path, allowlist={"names": ["RefogMonitor"], "paths": ["/tmp/"], "bundle_ids": [], "junk": 5})
    assert all("RefogMonitor" not in f["subject"] for f in report["findings"])
    assert report["summary"]["suppressed_by_allowlist"] == len(report["suppressed"]) > 0
    for bad in (None, "text", 5, {"names": "oops"}, {"names": [1, None]}, {"paths": [""]}):
        assert scan(tmp_path, allowlist=bad)["summary"]["findings"] == scan(tmp_path)["summary"]["findings"]


def test_signature_checks_are_limited_and_cached(tmp_path):
    calls = []

    def runner(path):
        calls.append(path)
        return "unsigned"

    procs = [{"pid": i, "name": "t", "exe": f"/Users/me/bin/t{i % 60}", "cmdline": [], "cwd": "/"} for i in range(200)]
    report = scan_system(processes=procs, launch_dirs=[tmp_path], tcc_dbs=[tmp_path / "x.db"],
                         check_signatures=True, signature_runner=runner)
    assert len(calls) == len(set(calls)) == 50
    assert any(f["id"] == "proc_unsigned" for f in report["findings"])


def test_script_reads_are_limited(tmp_path):
    reads = []
    procs = [{"pid": i, "name": "python3", "exe": "/usr/bin/python3", "cwd": "/", "cmdline": ["python3", f"/w/s{i}.py"]}
             for i in range(100)]
    scan_system(processes=procs, launch_dirs=[tmp_path], tcc_dbs=[tmp_path / "x.db"], check_signatures=False,
                script_reader=lambda p: reads.append(p))
    assert len(reads) == 20


def test_baseline_roundtrip_and_invalid_files(tmp_path):
    first = scan(tmp_path)
    save_baseline(first, tmp_path / "base.json")
    assert compare_to_baseline(first, tmp_path / "base.json")["new"] == []
    changed = scan_system(processes=PROCS + [{"pid": 9, "name": "KeyLogger", "exe": "/tmp/k", "cmdline": [], "cwd": "/"}],
                          launch_dirs=[tmp_path], tcc_dbs=[tmp_path / "x.db"], check_signatures=False,
                          script_reader=lambda p: "import pynput" if p == "/tmp/cap.py" else None)
    diff = compare_to_baseline(changed, tmp_path / "base.json")
    assert any("KeyLogger" in k for k in diff["new"]) and not diff["resolved"]
    assert compare_to_baseline(scan_system(processes=[], launch_dirs=[tmp_path], tcc_dbs=[]), tmp_path / "base.json")["resolved"]
    for content in ("not json", "[]", '{"keys": 5}', '{"keys": null}'):
        (tmp_path / "bad.json").write_text(content)
        with pytest.raises(ValueError):
            compare_to_baseline(first, tmp_path / "bad.json")
    with pytest.raises(ValueError):
        compare_to_baseline(first, tmp_path / "missing.json")


def test_report_is_json_serialisable_and_has_no_cmdline_or_env(tmp_path):
    text = json.dumps(scan(tmp_path))
    assert "cmdline" not in text and "environ" not in text and "username" not in text


def test_sample_report_matches_a_fresh_synthetic_scan():
    sample = json.loads(SAMPLE.read_text())
    assert sample["platform"] == "synthetic-demo"
    keys = finding_keys(sample)
    for expected in ("proc_input_api_script|python3 (pid 202)", "proc_monitoring_name|RefogMonitor (pid 303)",
                     "launch_suspicious_location|com.example.updater", "tcc_input_monitoring|com.example.macro-tool"):
        assert expected in keys
    assert not any("ollama" in k or "com.apple.Terminal" in k or "denied" in k for k in keys)


def test_scan_continues_when_tcc_database_is_unavailable(tmp_path):
    tcc_db = tmp_path / "unreadable.db"
    tcc_db.write_bytes(b"not a valid SQLite database")

    report = scan(tmp_path, tcc_dbs=[tcc_db])

    assert report["tcc"]["status"] == "unavailable"
    assert report["summary"]["processes_scanned"] == len(PROCS)
    assert report["summary"]["tcc_status"] == "unavailable"
    assert any(f["id"].startswith("proc_") for f in report["findings"])



def test_scan_includes_crontab_and_detects_suspicious_command(tmp_path, monkeypatch):
    from app import collectors

    monkeypatch.setattr(
        collectors, "collect_crontab",
        lambda: {
            "status": "ok",
            "detail": "mock crontab",
            "rows": [{
                "line": 4,
                "schedule": "@reboot",
                "command": "/tmp/RefogMonitor",
            }],
        },
    )

    report = scan(tmp_path)

    assert report["summary"]["cron_items"] == 1
    assert report["summary"]["cron_status"] == "ok"
    assert report["cron_items"][0]["line"] == 4
    ids = {finding["id"] for finding in report["findings"]}
    assert "cron_monitoring_command" in ids
    assert "cron_suspicious_location" in ids
