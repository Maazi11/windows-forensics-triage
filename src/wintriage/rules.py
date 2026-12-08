"""Triage rules. Each returns findings with ATT&CK mapping and the artifact rows behind them."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

from .artifacts import Event, parse_time

USER_WRITABLE = re.compile(r"\\(users\\public|appdata\\local\\temp|downloads|programdata|windows\\temp)\\", re.I)
WINDOWS_DIRS = re.compile(r"^c:\\windows\\(system32|syswow64|winsxs)\\", re.I)
LOLBINS = {"CERTUTIL.EXE", "RUNDLL32.EXE", "REGSVR32.EXE", "MSHTA.EXE", "BITSADMIN.EXE", "VSSADMIN.EXE",
           "WMIC.EXE", "INSTALLUTIL.EXE", "MSBUILD.EXE", "CMSTP.EXE"}
SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe", "winlogon.exe",
                "explorer.exe", "spoolsv.exe", "taskhostw.exe"}
OFFICE = re.compile(r"\\(winword|excel|powerpnt|outlook|mspub|onenote)\.exe", re.I)
SCRIPT_HOSTS = re.compile(r"^(powershell|pwsh|cmd|wscript|cscript|mshta)(\.exe)?\b", re.I)
SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    attack: list[str]
    time: datetime
    detail: str
    evidence: list[Event] = field(default_factory=list)


def _first(e: Event) -> datetime:
    return e.time


def wt001_user_writable_execution(events: list[Event]) -> list[Finding]:
    out = []
    for e in events:
        if e.source == "amcache" and e.raw.get("IsPeFile") == "True" and USER_WRITABLE.search(e.path + "\\"):
            unknown = not e.raw.get("ProductName")
            runs = [x for x in events if x.source == "prefetch" and x.path.lower() == e.path.lower()]
            detail = f"{e.path} ({'no product metadata' if unknown else 'product: ' + e.raw['ProductName']})"
            if runs:
                detail += f"; Prefetch: executed {len(runs)}x, last {max(x.time for x in runs):%Y-%m-%d %H:%M:%S}"
            out.append(Finding("WT-001", "Executable in a user-writable folder", "high" if unknown else "low",
                               ["T1204.002"], e.time, detail, [e] + runs))
    return out


def wt002_lolbin(events: list[Event]) -> list[Finding]:
    out, seen = [], set()
    for e in events:
        r = e.raw
        if e.source != "prefetch" or r.get("ExecutableName", "").upper() not in LOLBINS or id(r) in seen:
            continue
        if e.time != parse_time(r["LastRun"]):  # FilesLoaded describes the most recent run; anchor on that event
            continue
        seen.add(id(r))
        files = (r.get("FilesLoaded") or "").upper()
        reasons, attack, sev = [], ["T1218"], "medium"
        if "COMSVCS.DLL" in files:
            reasons.append("loaded comsvcs.dll (MiniDump)")
            attack, sev = ["T1003.001", "T1218.011"], "critical"
        if re.search(r"\\USERS\\PUBLIC\\|\\TEMP\\|\\DOWNLOADS\\", files):
            reasons.append("touched files in a user-writable folder")
            sev = "critical" if sev == "critical" else "high"
        if r.get("ExecutableName", "").upper() == "VSSADMIN.EXE":
            attack = ["T1490"]
        if r.get("ExecutableName", "").upper() == "CERTUTIL.EXE":
            attack = ["T1105", "T1140"]
        if int(r.get("RunCount") or 0) <= 2:
            reasons.append(f"rarely run (RunCount {r['RunCount']})")
        if not reasons:
            continue
        t = parse_time(r["LastRun"])
        exe = r["ExecutableName"].lower()
        # correlate: process-creation events (4688) for the same binary within 2 minutes add the command line
        related = [x for x in events if x.source == "evtx" and x.raw.get("EventId") == "4688"
                   and x.path.lower().startswith(exe) and abs((x.time - t).total_seconds()) <= 120]
        detail = "; ".join(reasons) + ("; command line from 4688: " + related[0].path if related else "")
        out.append(Finding("WT-002", f"Living-off-the-land binary: {exe}", sev, attack, t, detail, [e] + related))
    return out


def wt003_binary_without_metadata(events: list[Event], collected: datetime | None) -> list[Finding]:
    out = []
    for e in events:
        r = e.raw
        if e.source != "amcache" or r.get("IsPeFile") != "True" or r.get("IsOsComponent") == "True":
            continue
        if r.get("ProductName") or r.get("Version"):
            continue
        notes = ["no ProductName/Version"]
        link = parse_time(r.get("LinkDate", ""))
        if link and (link.year < 2000 or (collected and link > collected)):
            notes.append(f"implausible compile time {link:%Y-%m-%d %H:%M:%S}")
        if r.get("SHA1"):
            notes.append(f"SHA1 {r['SHA1']}")
        out.append(Finding("WT-003", "Unknown binary (no version information)", "high", ["T1027", "T1036"], e.time,
                           f"{e.path}: " + ", ".join(notes), [e]))
    return out


def wt004_office_child(events: list[Event]) -> list[Finding]:
    return [Finding("WT-004", "Office application started a script host", "high", ["T1566.001", "T1059.001"], e.time,
                    f"{e.raw.get('PayloadData1', '')} → {e.path[:90]}", [e])
            for e in events if e.source == "evtx" and e.raw.get("EventId") == "4688"
            and OFFICE.search(e.raw.get("PayloadData1", "")) and SCRIPT_HOSTS.search(e.path.strip())]


def wt005_account_changes(events: list[Event]) -> list[Finding]:
    out = []
    for e in events:
        eid = e.raw.get("EventId") if e.source == "evtx" else None
        if eid == "4720":
            out.append(Finding("WT-005", "Local user account created", "high", ["T1136.001"], e.time,
                               f"{e.raw.get('PayloadData1', '')} by {e.user}", [e]))
        elif eid == "4732" and "administrators" in (e.raw.get("PayloadData1", "") + e.raw.get("PayloadData2", "")).lower():
            out.append(Finding("WT-005", "Account added to local Administrators", "high", ["T1098"], e.time,
                               f"{e.raw.get('PayloadData2', '')} by {e.user}", [e]))
    return out


def wt006_log_cleared(events: list[Event]) -> list[Finding]:
    return [Finding("WT-006", f"{e.raw['Channel']} event log cleared", "critical", ["T1070.001"], e.time,
                    f"event {e.raw['EventId']} by {e.user or 'unknown'}", [e])
            for e in events if e.source == "evtx" and (e.raw.get("EventId"), e.raw.get("Channel")) in
            {("1102", "Security"), ("104", "System")}]


def wt007_masquerading(events: list[Event]) -> list[Finding]:
    return [Finding("WT-007", "System binary name outside Windows directories", "high", ["T1036.005"], e.time, e.path, [e])
            for e in events if e.source == "amcache" and e.raw.get("Name", "").lower() in SYSTEM_NAMES
            and not WINDOWS_DIRS.match(e.path) and not e.path.lower().startswith("c:\\windows\\explorer.exe")]


def run_all(events: list[Event], collected: datetime | None = None) -> list[Finding]:
    findings = (wt001_user_writable_execution(events) + wt002_lolbin(events) + wt003_binary_without_metadata(events, collected)
                + wt004_office_child(events) + wt005_account_changes(events) + wt006_log_cleared(events)
                + wt007_masquerading(events))
    return sorted(findings, key=lambda f: (f.time, SEV[f.severity]))


def pivots(findings: list[Finding]) -> dict[str, list[str]]:
    """Indicators worth sweeping for on other hosts."""
    sha1 = sorted({e.raw["SHA1"] for f in findings for e in f.evidence if e.source == "amcache" and e.raw.get("SHA1")
                   and f.severity in ("high", "critical")})
    paths = sorted({e.path.lower() for f in findings for e in f.evidence if e.path and e.source in ("amcache", "prefetch")
                    and f.severity in ("high", "critical") and USER_WRITABLE.search(e.path + "\\")})
    urls = sorted({u for f in findings for e in f.evidence for u in re.findall(r"https?://[^\s]+", e.path)})
    return {"sha1": sha1, "paths": paths, "urls": urls}
