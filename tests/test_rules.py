import pytest

from app import rules


def ids(findings):
    return {f["id"] for f in findings}


def proc(name="tool", exe="/Applications/Tool.app/Contents/MacOS/tool", **kw):
    return {"pid": 1, "name": name, "exe": exe, "cmdline": [name], "cwd": "/", **kw}


@pytest.mark.parametrize("path, expected", [
    ("/tmp/x", "suspicious"), ("/private/var/tmp/x", "suspicious"), ("/Users/Shared/x", "suspicious"),
    ("/Users/me/.hidden/bin/x", "hidden"), ("/Users/me/.stuff", "hidden"),
    ("/Users/me/.cargo/bin/rg", None), ("/Users/me/.pyenv/shims/python", None), ("/Applications/Safari.app/x", None),
    ("/usr/bin/python3", None), ("", None), (None, None), (5, None),
])
def test_location_class(path, expected):
    assert rules.location_class(path) == expected


def test_clean_process_has_no_findings():
    assert rules.check_process(proc()) == []


def test_process_locations_and_names():
    assert "proc_suspicious_location" in ids(rules.check_process(proc(exe="/tmp/a")))
    assert "proc_hidden_location" in ids(rules.check_process(proc(exe="/Users/me/.x/a")))
    for name in ("KeyLogger Pro", "logkext", "RefogMonitor", "Spyrix", "teramind-agent"):
        assert "proc_monitoring_name" in ids(rules.check_process(proc(name=name))), name
    for name in ("Keynote", "KeePassXC", "Karabiner-Elements", "keyboardd", "Safari"):
        assert rules.check_process(proc(name=name)) == [], name


def test_script_text_detection_and_no_false_alarm():
    hit = rules.check_process(proc(name="python3"), "from pynput import keyboard")
    assert "proc_input_api_script" in ids(hit) and hit[0]["severity"] == "medium"
    assert rules.check_process(proc(name="python3"), "print('hello')") == []
    assert rules.check_process(proc(name="python3"), None) == []


def test_signature_findings_and_multiple_indicators_escalate():
    assert ids(rules.check_process(proc(), signature="unsigned")) == {"proc_unsigned"}
    assert ids(rules.check_process(proc(), signature="adhoc")) == {"proc_unsigned"}
    assert rules.check_process(proc(), signature="signed") == [] and rules.check_process(proc(), signature="error") == []
    combined = rules.check_process(proc(name="RefogMonitor", exe="/tmp/RefogMonitor"), signature="unsigned")
    assert {"proc_multiple_indicators", "proc_monitoring_name", "proc_suspicious_location"} <= ids(combined)
    assert next(f for f in combined if f["id"] == "proc_multiple_indicators")["severity"] == "high"


def test_script_path_resolution():
    assert rules.script_path(proc(name="python3", cmdline=["python3", "/tmp/a.py"])) == "/tmp/a.py"
    assert rules.script_path(proc(name="python3.12", cmdline=["python3", "-u", "run.py"], cwd="/work")) == "/work/run.py"
    assert rules.script_path(proc(name="python3", cmdline=["python3", "-m", "app.cli"])) is None
    assert rules.script_path(proc(name="python3", cmdline=["python3", "run.py"], cwd="")) is None
    assert rules.script_path(proc(name="bash", cmdline=["bash", "/tmp/a.py"])) is None
    assert rules.script_path({"name": None, "cmdline": None}) is None


def test_signature_check_scope():
    assert rules.needs_signature_check("/Users/me/bin/tool") and rules.needs_signature_check("/Applications/X.app/x")
    for path in ("/System/Library/x", "/usr/bin/ls", "/opt/homebrew/bin/x", "relative", "", None):
        assert not rules.needs_signature_check(path)


def test_launch_item_rules():
    item = {"label": "com.example.up", "path": "/Users/me/Library/LaunchAgents/a.plist",
            "program": ["/private/tmp/up", "/Users/me/.h/x", "/opt/missing"],
            "exists": {"/private/tmp/up": True, "/Users/me/.h/x": True, "/opt/missing": False}}
    assert ids(rules.check_launch_item(item)) == {"launch_suspicious_location", "launch_hidden_location", "launch_target_missing"}
    fake = {"label": "com.apple.fake", "path": "/Users/me/Library/LaunchAgents/f.plist", "program": []}
    assert ids(rules.check_launch_item(fake)) == {"launch_apple_label_outside_system"}
    real = {"label": "com.apple.real", "path": "/System/Library/LaunchAgents/r.plist", "program": []}
    assert rules.check_launch_item(real) == []
    assert rules.check_launch_item({}) == []


def test_permission_rules():
    row = {"service": "kTCCServiceListenEvent", "client": "com.example.macro", "client_type": 0, "allowed": True}
    assert ids(rules.check_permission(row)) == {"tcc_input_monitoring"}
    assert rules.check_permission({**row, "service": "kTCCServiceAccessibility"})[0]["severity"] == "low"
    assert rules.check_permission({**row, "client": "com.apple.Terminal"}) == []
    assert rules.check_permission({**row, "allowed": False}) == []
    assert rules.check_permission({**row, "service": "kTCCServiceCamera"}) == []
    risky = rules.check_permission({**row, "client": "/tmp/x", "client_type": 1})
    assert ids(risky) == {"tcc_input_monitoring", "tcc_permission_suspicious_location"}
    assert rules.check_permission({}) == []
