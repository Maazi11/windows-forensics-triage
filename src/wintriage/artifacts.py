"""Load PECmd / AmcacheParser / EvtxECmd CSV exports into one normalised event list.

Only a small set of columns is required per tool, so newer tool versions with extra columns still load.
Timestamps are treated as UTC (the EZ tools export UTC by default)."""
from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

REQUIRED = {
    "prefetch": {"ExecutableName", "RunCount", "LastRun", "FilesLoaded"},
    "amcache": {"FullPath", "Name", "FileKeyLastWriteTimestamp", "SHA1", "ProductName", "IsOsComponent", "IsPeFile"},
    "evtx": {"TimeCreated", "EventId", "Channel", "MapDescription"},
}


@dataclass
class Event:
    time: datetime
    source: str                     # prefetch | amcache | evtx
    summary: str
    path: str = ""
    user: str = ""
    raw: dict = field(default_factory=dict, repr=False)
    tags: list[str] = field(default_factory=list)


def parse_time(value: str) -> datetime | None:
    v = (value or "").strip()
    if not v:
        return None
    v = v.replace("T", " ").rstrip("Z")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(v[:26], fmt)
        except ValueError:
            continue
    raise ValueError(f"unrecognised timestamp {value!r}")


def detect_kind(header: list[str]) -> str:
    cols = set(header)
    for kind, req in REQUIRED.items():
        if req <= cols:
            return kind
    raise ValueError("CSV does not look like PECmd, AmcacheParser or EvtxECmd output "
                     f"(columns: {', '.join(header[:8])}...)")


def executable_path(row: dict) -> str:
    """The full path of the executable from a PECmd row (the FilesLoaded entry ending in its name)."""
    name = row.get("ExecutableName", "").upper()
    for item in (row.get("FilesLoaded") or "").split(","):
        item = item.strip()
        if item.upper().endswith("\\" + name):
            # drop the \VOLUME{...} prefix, present as C:
            parts = item.split("\\", 2)
            return "C:\\" + parts[2] if len(parts) == 3 and parts[1].upper().startswith("VOLUME") else item
    return ""


def load_csv(path: Path) -> tuple[str, list[dict]]:
    with Path(path).open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        kind = detect_kind(reader.fieldnames or [])
        return kind, list(reader)


def to_events(kind: str, rows: list[dict]) -> list[Event]:
    events: list[Event] = []
    for r in rows:
        if kind == "prefetch":
            exe = executable_path(r)
            runs = [parse_time(r.get(k, "")) for k in ("LastRun", "PreviousRun0", "PreviousRun1")]
            for i, t in enumerate(t for t in runs if t):
                label = "last run" if i == 0 else "earlier run"
                events.append(Event(t, "prefetch", f"{r['ExecutableName']} executed ({label}, RunCount {r['RunCount']})",
                                    exe or r["ExecutableName"], raw=r))
        elif kind == "amcache":
            t = parse_time(r["FileKeyLastWriteTimestamp"])
            if t:
                events.append(Event(t, "amcache", f"Amcache entry {r['Name']}", r["FullPath"], raw=r))
        else:
            t = parse_time(r["TimeCreated"])
            if t:
                events.append(Event(t, "evtx", f"{r['EventId']} {r['MapDescription']}", r.get("ExecutableInfo", ""),
                                    r.get("UserName", ""), raw=r))
    return events


def load_folder(folder: Path) -> list[Event]:
    events: list[Event] = []
    found = False
    for p in sorted(Path(folder).glob("*.csv")):
        kind, rows = load_csv(p)
        events += to_events(kind, rows)
        found = True
    if not found:
        raise FileNotFoundError(f"no CSV files in {folder}")
    return sorted(events, key=lambda e: e.time)
