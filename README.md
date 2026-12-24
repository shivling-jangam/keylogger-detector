# Keylogger Detector

[![Keylogger Detector CI](https://github.com/shivling-jangam/keylogger-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/shivling-jangam/keylogger-detector/actions)

A defensive, **read-only** portfolio project that helps you review your own computer for signs of keystroke-capturing
software. It reviews four areas and reports findings with plain-language advice:

1. **Processes:** programs running from temporary, shared or hidden folders; names that resemble known keylogging or
   monitoring products; scripts that use keyboard-hook APIs (such as `pynput`); programs that are unsigned (macOS).
2. **Launch-at-login items:** LaunchAgents and LaunchDaemons that start programs from unusual places or point to missing files.

3. **Current-user cron entries:** scheduled commands are reviewed for monitoring-related names and unusual file locations. Other users' crontabs are not inspected.
4. **macOS permissions:** which apps hold **Input Monitoring** or **Accessibility** access, the permissions an app needs to
   observe keystrokes system-wide. This is the most reliable signal on a modern Mac.

**It never records keystrokes, screen content or files.** It only reads process information, launch-item property
files, the permission database (read-only) and the text of scripts that running interpreters execute (bounded to
512 KB, for keyword checks). Command-line arguments and environment variables are not stored in reports.
There is no web API on purpose: serving your process list over HTTP would be an unnecessary exposure.

## Architecture
```text
collectors (psutil, plistlib, read-only TCC query, codesign)  ->  rules (pure checks)  ->  scanner (report, allowlist, baseline)
                                                                                         ->  CLI    ->  Streamlit dashboard
```

## Setup (macOS)
```bash
brew install python@3.12
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
```

## Run
```bash
python -m app.cli                                     # scan this computer
python -m app.cli --allowlist my-allowlist.json       # hide items you trust (they are counted and listed as suppressed)
python -m app.cli --save-baseline data/baseline.json  # remember today's findings
python -m app.cli --compare data/baseline.json        # later: show what is new or resolved
python -m streamlit run dashboard/app.py              # dashboard with a synthetic demo report and a live scan mode
```
**Full Disk Access is optional for running the scanner.** Without it, process and launch-item
checks still run, but the Input Monitoring and Accessibility permission review may report
`unavailable`. Granting Full Disk Access to your terminal and restarting it may allow that
additional review; this project does not require you to grant it. You can also review these
permissions manually in System Settings > Privacy & Security > Input Monitoring and Accessibility.

Copy `sample_data/allowlist.example.json` to make your own allowlist (process names, path prefixes, bundle IDs).


## What the findings mean
| Severity | Meaning |
|---|---|
| high | Several suspicious traits together, or a launch item or permission tied to a temporary-folder program. Investigate first. |
| medium | Worth checking: input-monitoring permission, monitoring-style name, input-API script, temporary-folder location |
| low | Often harmless: accessibility permission, hidden folder, unsigned developer tool |
| info | Something could not be read |

If something looks genuinely suspicious: disconnect from the network, change important passwords **from a different
device**, remove the item, and consider a reinstall or professional help. Do not rely on this tool alone.

## Limitations
- It cannot prove a keylogger is present or absent. Hardware keyloggers, kernel-level or in-memory malware and tools that hide from normal process listings are not detected.
- Accessibility tools, password managers, automation apps (for example Karabiner or Hammerspoon) and parental-control or employee-monitoring software legitimately use the same permissions and will be flagged. Use the allowlist for software you trust.
- Name lists and keyword checks are small and easy to evade; expect false negatives. No detection rates are claimed.
- Process details for other users' or protected processes are unreadable without elevated access. Unreadable counts are reported.
- Login Items added through System Settings, other users' crontabs, browser extensions and kernel extensions are not inspected.
- Code-signature checks use macOS `codesign` and are limited to 50 programs per scan; ad-hoc signatures are common for developer builds.
- Exercised on macOS 26.6.2 (Apple Silicon): live process and launch-item collection and code-signature checks ran successfully. TCC permission-database access remained unavailable because Full Disk Access was not granted. Automated tests use synthetic data and fake permission databases.

## Future improvements
Login Items inspection, browser-extension review, a labelled test corpus, scheduled scans with notifications, Windows and Linux persistence checks.

## Live Demo

[Open Keylogger Detector Dashboard](https://keylogger-detector-r7jkdlksa7zbanmga5hzcg.streamlit.app)

**Note:** The public demo uses synthetic data. Live scanning of your Mac is available locally only.

## Dashboard Screenshots

The dashboard provides a synthetic demo report and a local live-scan mode.

![Keylogger Detector Dashboard](docs/images/dashboard-overview.png)

To try the dashboard locally, follow the Run instructions above. 


## Author

**Shivling Jangam**  
Cybersecurity Enthusiast | Aspiring SOC Analyst L1

- **GitHub:** [shivling-jangam](https://github.com/shivling-jangam)
- **LinkedIn:** [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)

Built as a defensive cybersecurity project for learning macOS security monitoring and threat detection.
