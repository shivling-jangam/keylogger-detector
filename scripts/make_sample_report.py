"""Regenerate sample_data/sample_report.json from SYNTHETIC data (fake processes, plists and permissions)."""

import json
import plistlib
import sqlite3
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))

from app.scanner import scan_system  # noqa: E402

processes = [
    {"pid": 101, "name": "Safari", "exe": "/Applications/Safari.app/Contents/MacOS/Safari", "cmdline": [], "cwd": "/"},
    {"pid": 202, "name": "python3", "exe": "/usr/bin/python3", "cwd": "/tmp/demo",
     "cmdline": ["python3", "/tmp/demo/capture.py"]},
    {"pid": 303, "name": "RefogMonitor", "exe": "/Users/demo/.hidden/RefogMonitor", "cmdline": ["RefogMonitor"], "cwd": "/"},
    {"pid": 404, "name": "ollama", "exe": "/Users/demo/.ollama/bin/ollama", "cmdline": ["ollama", "serve"], "cwd": "/"},
]
scripts = {"/tmp/demo/capture.py": "from pynput import keyboard\nlistener = keyboard.Listener(on_press=print)\n"}

with tempfile.TemporaryDirectory() as tmp:
    launch = Path(tmp) / "LaunchAgents"
    launch.mkdir()
    (launch / "com.example.updater.plist").write_bytes(plistlib.dumps(
        {"Label": "com.example.updater", "ProgramArguments": ["/private/tmp/updater", "--quiet"], "RunAtLoad": True}))
    (launch / "com.example.helper.plist").write_bytes(plistlib.dumps(
        {"Label": "com.example.helper", "ProgramArguments": ["/Applications/Helper.app/Contents/MacOS/helper"]}))
    db = Path(tmp) / "TCC.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER, last_modified INTEGER)")
    conn.executemany("INSERT INTO access VALUES (?,?,?,?,?)", [
        ("kTCCServiceListenEvent", "com.example.macro-tool", 0, 2, 1_790_000_000),
        ("kTCCServiceAccessibility", "/tmp/demo/capture", 1, 2, 1_790_000_100),
        ("kTCCServiceAccessibility", "com.apple.Terminal", 0, 2, 1_790_000_200),
        ("kTCCServiceListenEvent", "com.example.denied", 0, 0, 1_790_000_300)])
    conn.commit()
    conn.close()
    report = scan_system(processes=processes, launch_dirs=[launch], tcc_dbs=[db], check_signatures=False,
                         script_reader=lambda p: scripts.get(p))

report["platform"] = "synthetic-demo"
report["scanned_at"] = "2026-12-24T00:00:00+00:00"
(root / "sample_data" / "sample_report.json").write_text(json.dumps(report, indent=2) + "\n")
print(report["summary"])
