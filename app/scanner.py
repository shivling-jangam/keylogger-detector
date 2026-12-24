"""Orchestrates collectors and rules into one report. Read-only; it never captures keystrokes."""

import json
import sys
from datetime import datetime, timezone

from app import collectors, rules

METHOD = "local_heuristic_scan"
INTERPRETATION = (
    "This scan lists suspicious traits and permissions for you to review. It cannot prove that a keylogger is present or "
    "absent. It does not detect hardware keyloggers, kernel-level or in-memory malware, or tools that hide from normal "
    "process listings. Many flagged items are legitimate accessibility, automation or monitoring software.")
LIMITATIONS = [
    "No keystrokes, screen content or file contents (other than script text for keyword checks) are read or stored.",
    "Heuristics and name lists are incomplete and can produce false positives and false negatives.",
    "Some processes and permission data are not readable without elevated access (Full Disk Access on macOS).",
]
MAX_SCRIPT_READS = 20
MAX_SIGNATURE_CHECKS = 50


def _allowlisted(finding: dict, allowlist: dict) -> bool:
    names = set(allowlist.get("names", [])) | set(allowlist.get("bundle_ids", []))
    paths = tuple(p for p in allowlist.get("paths", []) if isinstance(p, str) and p)
    return any(i in names or (paths and i.startswith(paths)) for i in finding["identifiers"])


def clean_allowlist(data) -> dict:
    """Keep only string lists under the known keys; anything else is ignored."""
    data = data if isinstance(data, dict) else {}
    return {key: [v for v in data.get(key, []) if isinstance(v, str)][:500] for key in ("names", "paths", "bundle_ids")}


def scan_system(processes=None, launch_dirs=None, tcc_dbs=None, allowlist=None, check_signatures=None,
                signature_runner=collectors.codesign_status, script_reader=collectors.read_script) -> dict:
    """Run all checks. Arguments allow tests and demos to supply data instead of reading the live system."""
    allowlist = clean_allowlist(allowlist)
    unreadable = 0
    if processes is None:
        processes, unreadable = collectors.collect_processes()
    check_signatures = sys.platform == "darwin" if check_signatures is None else check_signatures

    findings, script_reads, signature_checks, signatures = [], 0, 0, {}
    for process in processes:
        text = None
        path = rules.script_path(process)
        if path and script_reads < MAX_SCRIPT_READS:
            script_reads += 1
            text = script_reader(path)
        status = None
        exe = process.get("exe") or ""
        if check_signatures and rules.needs_signature_check(exe):
            if exe not in signatures and signature_checks < MAX_SIGNATURE_CHECKS:
                signature_checks += 1
                signatures[exe] = signature_runner(exe)
            status = signatures.get(exe)
        findings += rules.check_process(process, text, status)

    items, problems = collectors.collect_launch_items(collectors.DEFAULT_LAUNCH_DIRS if launch_dirs is None else launch_dirs)
    for item in items:
        findings += rules.check_launch_item(item)
    for problem in problems:
        findings.append(rules.finding("launch_unreadable", "info", "persistence", "Launch item could not be read",
                                      problem["path"], problem["problem"], "Open the file manually if you want to inspect it.",
                                      (problem["path"],)))

    tcc = collectors.read_tcc(collectors.DEFAULT_TCC_DBS if tcc_dbs is None else tcc_dbs)
    for row in tcc["rows"]:
        findings += rules.check_permission(row)

    cron = collectors.collect_crontab()
    for item in cron["rows"]:
        findings += rules.check_cron_item(item)

    kept = [f for f in findings if not _allowlisted(f, allowlist)]
    suppressed = [{"id": f["id"], "subject": f["subject"]} for f in findings if _allowlisted(f, allowlist)]
    kept.sort(key=lambda f: (rules.SEVERITY_RANK[f["severity"]], f["category"], f["subject"], f["id"]))
    counts = {s: sum(1 for f in kept if f["severity"] == s) for s in rules.SEVERITY_RANK}
    return {
        "status": "completed", "method": METHOD, "platform": sys.platform,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {"processes_scanned": len(processes), "processes_unreadable": unreadable,
                    "launch_items": len(items), "permissions_reviewed": len(tcc["rows"]),
                    "tcc_status": tcc["status"], "cron_items": len(cron["rows"]),
                    "cron_status": cron["status"], "findings": len(kept),
                    "suppressed_by_allowlist": len(suppressed),
                    "by_severity": counts},
        "findings": kept, "suppressed": suppressed,
        "launch_items": [{"label": i["label"], "path": i["path"], "program": i["program"]} for i in items[:200]],
        "permissions": tcc["rows"][:200], "tcc": {"status": tcc["status"], "detail": tcc["detail"]},
        "cron_items": cron["rows"][:200],
        "cron": {"status": cron["status"], "detail": cron["detail"]},
        "interpretation": INTERPRETATION, "limitations": LIMITATIONS,
    }


def finding_keys(report: dict) -> set[str]:
    return {f"{f['id']}|{f['subject']}" for f in report.get("findings", [])}


def save_baseline(report: dict, path) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"created": report["scanned_at"], "keys": sorted(finding_keys(report))}, handle, indent=2)


def compare_to_baseline(report: dict, path) -> dict:
    """Return {'new': [...], 'resolved': [...]} compared with a saved baseline."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = handle.read(1_000_000)
        data = json.loads(raw)
        old = {k for k in data["keys"] if isinstance(k, str)}
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("Baseline file is missing or not valid.")
    current = finding_keys(report)
    return {"new": sorted(current - old), "resolved": sorted(old - current), "baseline_created": data.get("created")}
