"""Streamlit dashboard: python -m streamlit run dashboard/app.py
Read-only: it never records keystrokes, screen content or files."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from app.scanner import compare_to_baseline, save_baseline, scan_system  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "sample_data" / "sample_report.json"
BASELINE = ROOT / "data" / "baseline.json"

st.set_page_config(page_title="Keylogger Detector", layout="wide")
st.title("Keylogger Detector")
st.caption("Defensive, read-only review of processes, launch items, current-user cron entries and input-monitoring permissions. "
           "It cannot prove a keylogger is present or absent.")

mode = st.radio("Mode", ["Sample report (synthetic)", "Scan this computer"], horizontal=True)
report = None
if mode.startswith("Sample"):
    report = json.loads(SAMPLE.read_text(encoding="utf-8"))
    st.info("Synthetic demo data. Nothing here comes from your computer.")
else:
    if st.button("Run scan", key="scan_button"):
        st.session_state["report"] = scan_system()
    report = st.session_state.get("report")
    if report is None:
        st.info("Click Run scan. Process and launch-item checks work without Full Disk Access; some macOS permission data may be unavailable.")

if report:
    s = report["summary"]
    cols = st.columns(5)
    cols[0].metric("Processes", s["processes_scanned"])
    cols[1].metric("Launch items", s["launch_items"])
    cols[2].metric("Permissions reviewed", s["permissions_reviewed"])
    cols[3].metric("Findings", s["findings"])
    cols[4].metric("High / medium", f"{s['by_severity']['high']} / {s['by_severity']['medium']}")
    if report["tcc"]["status"] != "ok":
        st.warning(report["tcc"]["detail"])
    if s["processes_unreadable"]:
        st.caption(f"{s['processes_unreadable']} process(es) could not be inspected (not enough access).")

    st.subheader("Findings")
    if report["findings"]:
        table = pd.DataFrame(report["findings"])
        st.dataframe(table[["severity", "category", "id", "subject", "evidence"]], use_container_width=True, hide_index=True)
        for f in report["findings"]:
            with st.expander(f"{f['severity']} - {f['id']} - {f['subject']}"):
                st.write(f["title"])
                st.write(f"**What to do:** {f['recommendation']}")
    else:
        st.success("No findings. This does not prove the computer is free of keyloggers.")

    permissions, launch, cron = st.tabs(["Input-monitoring permissions", "Launch items", "Cron entries"])
    permissions.dataframe(pd.DataFrame(report["permissions"]), use_container_width=True, hide_index=True)
    launch.dataframe(pd.DataFrame(report["launch_items"]), use_container_width=True, hide_index=True)
    if report["cron"]["status"] != "ok":
        cron.warning(report["cron"]["detail"])
    cron.dataframe(pd.DataFrame(report["cron_items"]), use_container_width=True, hide_index=True)

    left, right = st.columns(2)
    if left.button("Save as baseline", key="save_baseline"):
        BASELINE.parent.mkdir(parents=True, exist_ok=True)
        save_baseline(report, BASELINE)
        left.success("Baseline saved. Later scans can show what is new.")
    if right.button("Compare with baseline", key="compare_baseline"):
        try:
            diff = compare_to_baseline(report, BASELINE)
            right.write(f"{len(diff['new'])} new, {len(diff['resolved'])} resolved since {diff['baseline_created']}")
            if diff["new"]:
                right.code("\n".join(diff["new"]))
        except ValueError as error:
            right.error(str(error))
    st.download_button("Download report (JSON)", json.dumps(report, indent=2), file_name="keylogger-scan.json", key="download")
    st.caption(report["interpretation"])
