"""Command line: python -m app.cli [--allowlist FILE] [--save-baseline FILE | --compare FILE] [--json]"""

import argparse
import json
from pathlib import Path

from app.scanner import compare_to_baseline, save_baseline, scan_system


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Read-only scan for keylogger indicators on this computer.",
                                     allow_abbrev=False)
    parser.add_argument("--allowlist", help="JSON file with names, paths and bundle_ids you trust")
    parser.add_argument("--save-baseline")
    parser.add_argument("--compare")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    allowlist = None
    if args.allowlist:
        try:
            allowlist = json.loads(Path(args.allowlist).read_text(encoding="utf-8")[:1_000_000])
        except (OSError, ValueError):
            print("Error: allowlist file is missing or not valid JSON.")
            return 1
    report = scan_system(allowlist=allowlist)
    diff = None
    if args.compare:
        try:
            diff = compare_to_baseline(report, args.compare)
        except ValueError as error:
            print(f"Error: {error}")
            return 1
    if args.save_baseline:
        save_baseline(report, args.save_baseline)

    if args.json:
        print(json.dumps({**report, "baseline_diff": diff}, indent=2))
        return 0
    s = report["summary"]
    print(f"Processes: {s['processes_scanned']} ({s['processes_unreadable']} unreadable)  "
          f"Launch items: {s['launch_items']}  Cron entries: {s['cron_items']} [{s['cron_status']}]  "
          f"Permissions reviewed: {s['permissions_reviewed']} [{s['tcc_status']}]")
    print(f"Findings: {s['findings']}  {s['by_severity']}  (allowlisted: {s['suppressed_by_allowlist']})")
    for f in report["findings"]:
        print(f"[{f['severity'].upper():6}] {f['category']:11} {f['id']}: {f['subject']}")
    if report["tcc"]["status"] != "ok":
        print("Note:", report["tcc"]["detail"])
    if diff:
        print(f"Since baseline: {len(diff['new'])} new, {len(diff['resolved'])} resolved")
        for key in diff["new"]:
            print("  NEW", key)
    print(report["interpretation"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
