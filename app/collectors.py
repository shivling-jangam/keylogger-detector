"""Read-only collectors for local system information. Nothing here records input or modifies anything."""

import os
import plistlib
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import psutil

MAX_PLIST_BYTES = 1_000_000
MAX_SCRIPT_BYTES = 512_000
DEFAULT_LAUNCH_DIRS = [Path.home() / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
DEFAULT_TCC_DBS = [Path.home() / "Library/Application Support/com.apple.TCC/TCC.db",
                   Path("/Library/Application Support/com.apple.TCC/TCC.db")]


def collect_processes() -> tuple[list[dict], int]:
    """Return (processes, unreadable_count). Environment variables are never read."""
    found, unreadable = [], 0
    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "cwd", "username"]):
        info = proc.info
        if info["pid"] == os.getpid():
            continue
        if not info.get("exe"):
            unreadable += 1
        found.append({"pid": info["pid"], "name": info.get("name") or "", "exe": info.get("exe") or "",
                      "cmdline": info.get("cmdline") or [], "cwd": info.get("cwd") or "",
                      "username": info.get("username") or ""})
    return found, unreadable


def read_script(path: str | None) -> str | None:
    """Read a script's text (bounded) for static keyword checks. Returns None if unreadable."""
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "rb") as handle:
            return handle.read(MAX_SCRIPT_BYTES).decode("utf-8", errors="ignore")
    except OSError:
        return None


def codesign_status(path: str) -> str:
    """'signed', 'adhoc', 'unsigned' or 'error' using macOS codesign (fixed arguments, no shell, 5 s limit)."""
    if sys.platform != "darwin" or not path.startswith("/") or not os.path.isfile(path):
        return "error"
    try:
        result = subprocess.run(["codesign", "-dv", "--verbose=2", path], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return "error"
    text = result.stderr
    if "not signed at all" in text:
        return "unsigned"
    if "Signature=adhoc" in text:
        return "adhoc"
    return "signed" if "Authority=" in text else "error"


def collect_launch_items(directories) -> tuple[list[dict], list[dict]]:
    """Return (items, problems). Parses .plist files with plistlib; never executes anything."""
    items, problems = [], []
    for directory in directories:
        directory = Path(directory)
        try:
            files = sorted(directory.glob("*.plist")) if directory.is_dir() else []
        except OSError:
            continue
        for file in files:
            try:
                if file.stat().st_size > MAX_PLIST_BYTES:
                    raise ValueError("too large")
                with open(file, "rb") as handle:
                    data = plistlib.load(handle)
                if not isinstance(data, dict):
                    raise ValueError("not a dictionary")
            except (OSError, ValueError, plistlib.InvalidFileException):
                problems.append({"path": str(file), "problem": "could not be read as a property list"})
                continue
            args = data.get("ProgramArguments") if isinstance(data.get("ProgramArguments"), list) else []
            candidates = ([data["Program"]] if isinstance(data.get("Program"), str) else []) + [a for a in args if isinstance(a, str)]
            programs = [c for c in candidates if c.startswith("/")][:8]
            items.append({"label": str(data.get("Label") or file.stem)[:200], "path": str(file), "program": programs,
                          "exists": {p: os.path.exists(p) for p in programs}})
    return items, problems



MAX_CRON_LINES = 200
MAX_CRON_LINE_LENGTH = 1000


def collect_crontab() -> dict:
    """Read the current user's crontab only. Never creates or changes scheduled jobs."""
    try:
        result = subprocess.run(
            ["crontab", "-l"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return {"status": "unavailable", "detail": str(error)[:200], "rows": []}

    if result.returncode != 0:
        message = (result.stderr or "").strip()
        if "no crontab" in message.lower():
            return {"status": "ok", "detail": "No current-user crontab entries.", "rows": []}
        return {
            "status": "unavailable",
            "detail": message[:200] or "Could not read the current user's crontab.",
            "rows": [],
        }

    rows = []
    for number, raw in enumerate(result.stdout.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or len(rows) >= MAX_CRON_LINES:
            continue
        line = line[:MAX_CRON_LINE_LENGTH]

        parts = line.split(None, 1)
        if parts and parts[0].startswith("@") and len(parts) == 2:
            schedule, command = parts
        else:
            fields = line.split(None, 5)
            if len(fields) == 6:
                schedule = " ".join(fields[:5])
                command = fields[5]
            else:
                schedule = "(unparsed)"
                command = line

        rows.append({
            "line": number,
            "schedule": schedule[:100],
            "command": command[:MAX_CRON_LINE_LENGTH],
        })

    return {"status": "ok", "detail": "Current-user crontab read.", "rows": rows}


def read_tcc(paths) -> dict:
    """Read Accessibility / Input Monitoring grants from TCC databases (read-only). Needs Full Disk Access."""
    rows, denied, seen = [], 0, 0
    for path in map(Path, paths):
        try:
            if not path.exists():
                continue
        except OSError:
            denied += 1
            continue
        seen += 1
        try:
            conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
            try:
                columns = {r[1] for r in conn.execute("PRAGMA table_info(access)")}
                allowed = "auth_value = 2" if "auth_value" in columns else "allowed = 1"
                stamp = "last_modified" if "last_modified" in columns else "0"
                query = (f"SELECT service, client, client_type, {stamp} FROM access WHERE {allowed} AND service IN (?, ?)")
                for service, client, client_type, modified in conn.execute(
                        query, ("kTCCServiceListenEvent", "kTCCServiceAccessibility")):
                    rows.append({"service": service, "client": str(client), "client_type": client_type, "allowed": True,
                                 "last_modified": datetime.fromtimestamp(modified, timezone.utc).isoformat() if modified else None})
            finally:
                conn.close()
        except (sqlite3.Error, OSError):
            denied += 1
    if rows or (seen and not denied):
        return {"status": "ok", "detail": "Read permission grants.", "rows": rows}
    if denied:
        return {"status": "unavailable", "rows": rows,
                "detail": "Could not read the permission database. Grant your terminal Full Disk Access in System Settings > Privacy & Security, then retry."}
    return {"status": "unsupported", "detail": "No macOS permission database found on this system.", "rows": []}
