import os
import plistlib
import sqlite3

from app import collectors


def test_collect_processes_finds_real_processes_and_skips_self():
    processes, unreadable = collectors.collect_processes()
    assert processes and all({"pid", "name", "exe", "cmdline"} <= set(p) for p in processes)
    assert os.getpid() not in {p["pid"] for p in processes} and unreadable >= 0


def test_read_script_is_bounded_and_safe(tmp_path):
    big = tmp_path / "a.py"
    big.write_bytes(b"x" * (collectors.MAX_SCRIPT_BYTES + 100))
    assert len(collectors.read_script(str(big))) == collectors.MAX_SCRIPT_BYTES
    assert collectors.read_script(None) is None and collectors.read_script(str(tmp_path / "none.py")) is None
    assert collectors.read_script(str(tmp_path)) is None


def test_codesign_status_never_runs_off_macos():
    assert collectors.codesign_status("relative/path") == "error"
    assert collectors.codesign_status("/does/not/exist") == "error"


def test_launch_items_parse_and_problems(tmp_path):
    (tmp_path / "good.plist").write_bytes(plistlib.dumps({"Label": "com.x.good", "ProgramArguments": ["/bin/ls", "-l", 5]}))
    (tmp_path / "prog.plist").write_bytes(plistlib.dumps({"Program": "/definitely/missing", "Label": "com.x.prog"}))
    (tmp_path / "bad.plist").write_bytes(b"not a plist")
    (tmp_path / "list.plist").write_bytes(plistlib.dumps(["a"]))
    (tmp_path / "other.txt").write_text("ignored")
    items, problems = collectors.collect_launch_items([tmp_path, tmp_path / "missing-dir"])
    by_label = {i["label"]: i for i in items}
    assert by_label["com.x.good"]["program"] == ["/bin/ls"] and by_label["com.x.good"]["exists"] == {"/bin/ls": True}
    assert by_label["com.x.prog"]["exists"] == {"/definitely/missing": False}
    assert len(problems) == 2


def make_tcc(path, modern=True):
    conn = sqlite3.connect(path)
    if modern:
        conn.execute("CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER, last_modified INTEGER)")
        rows = [("kTCCServiceListenEvent", "a.b", 0, 2, 1_700_000_000), ("kTCCServiceListenEvent", "denied", 0, 0, 1),
                ("kTCCServiceCamera", "cam", 0, 2, 1), ("kTCCServiceAccessibility", "/x/y", 1, 2, 1_700_000_001)]
        conn.executemany("INSERT INTO access VALUES (?,?,?,?,?)", rows)
    else:
        conn.execute("CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, allowed INTEGER)")
        conn.executemany("INSERT INTO access VALUES (?,?,?,?)", [("kTCCServiceAccessibility", "old.app", 0, 1),
                                                               ("kTCCServiceAccessibility", "off.app", 0, 0)])
    conn.commit()
    conn.close()


def test_read_tcc_modern_and_legacy_schemas(tmp_path):
    make_tcc(tmp_path / "new.db")
    result = collectors.read_tcc([tmp_path / "new.db"])
    assert result["status"] == "ok" and {r["client"] for r in result["rows"]} == {"a.b", "/x/y"}
    assert next(r for r in result["rows"] if r["client"] == "a.b")["last_modified"].startswith("2023-11-14")
    make_tcc(tmp_path / "old.db", modern=False)
    assert [r["client"] for r in collectors.read_tcc([tmp_path / "old.db"])["rows"]] == ["old.app"]


def test_read_tcc_unsupported_unreadable_and_read_only(tmp_path):
    assert collectors.read_tcc([tmp_path / "nope.db"])["status"] == "unsupported"
    (tmp_path / "junk.db").write_bytes(b"this is not a sqlite database at all" * 10)
    assert collectors.read_tcc([tmp_path / "junk.db"])["status"] == "unavailable"
    make_tcc(tmp_path / "ro.db")
    before = (tmp_path / "ro.db").read_bytes()
    collectors.read_tcc([tmp_path / "ro.db"])
    assert (tmp_path / "ro.db").read_bytes() == before



def test_collect_crontab_parses_entries_without_modifying_them(monkeypatch):
    from types import SimpleNamespace

    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(
            returncode=0,
            stdout="# comment\n\n*/5 * * * * /usr/bin/example\n@reboot /tmp/unknown-tool\n",
            stderr="",
        )

    monkeypatch.setattr(collectors.subprocess, "run", fake_run)
    result = collectors.collect_crontab()

    assert result["status"] == "ok"
    assert len(result["rows"]) == 2
    assert result["rows"][0]["schedule"] == "*/5 * * * *"
    assert result["rows"][0]["command"] == "/usr/bin/example"
    assert result["rows"][1]["schedule"] == "@reboot"
    assert calls[0][0] == ["crontab", "-l"]
    assert calls[0][1]["timeout"] == 5
    assert calls[0][1]["capture_output"] is True


def test_collect_crontab_handles_no_crontab_and_unavailable(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(
        collectors.subprocess, "run",
        lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="no crontab for test"),
    )
    assert collectors.collect_crontab()["status"] == "ok"
    assert collectors.collect_crontab()["rows"] == []

    def unavailable(*args, **kwargs):
        raise FileNotFoundError("crontab unavailable")

    monkeypatch.setattr(collectors.subprocess, "run", unavailable)
    assert collectors.collect_crontab()["status"] == "unavailable"
