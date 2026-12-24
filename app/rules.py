"""Pure detection rules over plain data. No system access happens in this module."""

import re

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
SUSPICIOUS_DIRS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/dev/shm/", "/users/shared/")
COMMON_HIDDEN_DIRS = {".cargo", ".pyenv", ".local", ".rustup", ".nvm", ".npm", ".vscode", ".docker", ".config",
                      ".asdf", ".sdkman", ".volta", ".bun", ".deno", ".cache", ".ollama", ".conda", ".oh-my-zsh"}
SIGNED_LOCATIONS = ("/system/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/libexec/", "/library/apple/",
                    "/opt/homebrew/", "/usr/local/")
MONITOR_NAMES = re.compile(
    r"keylog|key[-_ ]?logger|keystroke[-_ ]?(?:record|log|captur|monitor)|logkext|refog|spyrix|ardamax|spytech|"
    r"spectorsoft|teramind|activtrak|flexispy|mspy|kidlogger|hoverwatch", re.I)
INPUT_API_TOKENS = ["pynput", "pyxhook", "CGEventTapCreate", "IOHIDManager", "addGlobalMonitorForEvents",
                    "GetAsyncKeyState", "SetWindowsHookEx", "import keyboard", "from keyboard import"]
INTERPRETERS = ("python", "node", "ruby", "perl")
SCRIPT_SUFFIXES = (".py", ".js", ".rb", ".pl")
TCC_SERVICES = {"kTCCServiceListenEvent": ("tcc_input_monitoring", "medium", "Input Monitoring",
                                           "can observe keystrokes system-wide"),
                "kTCCServiceAccessibility": ("tcc_accessibility", "low", "Accessibility",
                                             "can control the computer and may observe input")}


def location_class(path: str) -> str | None:
    """Return 'suspicious', 'hidden' or None for a file path."""
    if not isinstance(path, str) or not path:
        return None
    lowered = path.lower()
    if lowered.startswith(SUSPICIOUS_DIRS):
        return "suspicious"
    parts = [p for p in path.split("/") if p and p not in (".", "..")]
    if any(p.startswith(".") and p.lower() not in COMMON_HIDDEN_DIRS for p in parts):
        return "hidden"
    return None


def needs_signature_check(path: str) -> bool:
    return isinstance(path, str) and path.startswith("/") and not path.lower().startswith(SIGNED_LOCATIONS)


def finding(fid, severity, category, title, subject, evidence, recommendation, identifiers=()):
    return {"id": fid, "severity": severity, "category": category, "title": title, "subject": str(subject)[:200],
            "evidence": str(evidence)[:200], "recommendation": recommendation,
            "identifiers": [str(i) for i in identifiers if i]}


def script_path(process: dict) -> str | None:
    """Path of the script an interpreter process runs (absolute, or relative to its cwd), else None."""
    name = (process.get("name") or "").lower()
    if not name.startswith(INTERPRETERS):
        return None
    for arg in (process.get("cmdline") or [])[1:]:
        if isinstance(arg, str) and not arg.startswith("-") and arg.endswith(SCRIPT_SUFFIXES):
            if arg.startswith("/"):
                return arg
            cwd = process.get("cwd")
            return f"{cwd.rstrip('/')}/{arg}" if isinstance(cwd, str) and cwd.startswith("/") else None
        if arg == "-m":
            return None
    return None


def check_process(process: dict, script_text: str | None = None, signature: str | None = None) -> list[dict]:
    """Findings for one process. `signature` is 'signed', 'adhoc', 'unsigned', 'error' or None (not checked)."""
    name, exe = process.get("name") or "", process.get("exe") or ""
    subject = f"{name} (pid {process.get('pid')})"
    ids = (name, exe)
    out = []
    where = location_class(exe)
    if where == "suspicious":
        out.append(finding("proc_suspicious_location", "medium", "process", "Process runs from a temporary or shared folder",
                           subject, exe, "Check where this program came from. Legitimate software rarely runs from here.", ids))
    elif where == "hidden":
        out.append(finding("proc_hidden_location", "low", "process", "Process runs from a hidden folder", subject, exe,
                           "Confirm you know what installed this program.", ids))
    if MONITOR_NAMES.search(name) or MONITOR_NAMES.search(exe.rsplit("/", 1)[-1]):
        out.append(finding("proc_monitoring_name", "medium", "process",
                           "Name resembles keylogging or monitoring software", subject, name,
                           "Some of these are legitimate parental-control or employee-monitoring tools. Confirm you installed it.", ids))
    if script_text:
        hits = [t for t in INPUT_API_TOKENS if t in script_text]
        if hits:
            out.append(finding("proc_input_api_script", "medium", "process",
                               "Script uses keyboard or input-event APIs", subject, ", ".join(hits[:3]),
                               "Automation tools and accessibility helpers use these APIs legitimately. Read the script to confirm.",
                               ids + (script_path(process),)))
    if signature in ("unsigned", "adhoc"):
        out.append(finding("proc_unsigned", "low", "process",
                           "Program is not signed by an identified developer" if signature == "unsigned" else "Program is only ad-hoc signed",
                           subject, f"signature: {signature}",
                           "Unsigned builds are common for developer tools; unknown unsigned programs deserve a closer look.", ids))
    if len({f["id"] for f in out}) >= 2:
        out.append(finding("proc_multiple_indicators", "high", "process", "Several suspicious traits on one process", subject,
                           ", ".join(sorted(f["id"] for f in out)), "Investigate this process first.", ids))
    return out


def check_launch_item(item: dict) -> list[dict]:
    """item: {'label', 'path' (plist file), 'program' (list of absolute paths found), 'exists': {path: bool}}."""
    label, plist = item.get("label") or "(no label)", item.get("path") or ""
    ids = (label, plist, *item.get("program", []))
    out = []
    if label.startswith("com.apple.") and not plist.startswith("/System/"):
        out.append(finding("launch_apple_label_outside_system", "medium", "persistence",
                           "Launch item uses an Apple-style label outside /System", label, plist,
                           "Real Apple jobs live under /System. Check who created this file.", ids))
    for program in item.get("program", []):
        where = location_class(program)
        if where == "suspicious":
            out.append(finding("launch_suspicious_location", "high", "persistence",
                               "Launch item starts a program from a temporary or shared folder", label, program,
                               "Remove it only after confirming it is not yours.", ids))
        elif where == "hidden":
            out.append(finding("launch_hidden_location", "medium", "persistence",
                               "Launch item starts a program from a hidden folder", label, program,
                               "Confirm you know what installed this.", ids))
        if item.get("exists", {}).get(program) is False:
            out.append(finding("launch_target_missing", "low", "persistence", "Launch item points to a missing program",
                               label, program, "Usually a leftover from an uninstalled app; safe to remove if unknown.", ids))
    return out


def check_permission(row: dict) -> list[dict]:
    """row: {'service', 'client', 'client_type' (0 bundle id, 1 path), 'allowed'}."""
    meta = TCC_SERVICES.get(row.get("service"))
    client = row.get("client") or ""
    if not meta or not row.get("allowed"):
        return []
    fid, severity, label, ability = meta
    if client.startswith("com.apple."):
        return []
    out = [finding(fid, severity, "permission", f"{label} permission granted", client,
                   f"{label}: allowed", f"This app {ability}. Remove it in System Settings > Privacy & Security if you do not use it.",
                   (client,))]
    if row.get("client_type") == 1 and location_class(client):
        out.append(finding("tcc_permission_suspicious_location", "high", "permission",
                           f"{label} granted to a program in an unusual location", client, client,
                           "Revoke the permission and investigate this program.", (client,)))
    return out



def check_cron_item(item: dict) -> list[dict]:
    """Flag potentially suspicious cron commands for manual review."""
    command = item.get("command") or ""
    line = item.get("line", "?")
    schedule = item.get("schedule") or "(unknown schedule)"
    subject = f"crontab line {line}"
    out = []
    identifiers = (command,)

    if MONITOR_NAMES.search(command):
        out.append(finding(
            "cron_monitoring_command", "medium", "persistence",
            "Cron command contains a monitoring-related name",
            subject, command,
            "Confirm that you installed and recognize this scheduled command.",
            identifiers,
        ))

    paths = re.findall(r"/[A-Za-z0-9_./-]+", command)
    for path in paths:
        where = location_class(path)
        if where == "suspicious":
            out.append(finding(
                "cron_suspicious_location", "high", "persistence",
                "Cron command references a program in a temporary or shared folder",
                subject, f"{schedule}: {path}",
                "Investigate the scheduled command and its file before taking action.",
                identifiers + (path,),
            ))
            break
        if where == "hidden":
            out.append(finding(
                "cron_hidden_location", "medium", "persistence",
                "Cron command references a program in a hidden folder",
                subject, f"{schedule}: {path}",
                "Confirm that you recognize the scheduled program and its purpose.",
                identifiers + (path,),
            ))
            break

    return out
