"""wintriage <folder-with-EZ-tool-CSVs> [--host NAME] [--start ...] [--end ...] [--out reports]"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .artifacts import load_folder, parse_time
from .report import to_csv, to_html, to_json, to_markdown
from .rules import run_all


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # legacy Windows consoles (cp1252/cp437) can't print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="wintriage", description="Triage Windows artifacts exported by PECmd, AmcacheParser, EvtxECmd.")
    ap.add_argument("folder", type=Path)
    ap.add_argument("--host", help="host name for the report (default: folder name)")
    ap.add_argument("--start", help="only events at/after this UTC time (YYYY-MM-DD HH:MM:SS)")
    ap.add_argument("--end", help="only events at/before this UTC time")
    ap.add_argument("--out", type=Path, default=Path("reports"))
    args = ap.parse_args(argv)
    try:
        events = load_folder(args.folder)
        start, end = parse_time(args.start or ""), parse_time(args.end or "")
        events = [e for e in events if (not start or e.time >= start) and (not end or e.time <= end)]
        collected = max((e.time for e in events), default=None)
        findings = run_all(events, collected)
        host = args.host or args.folder.name
        args.out.mkdir(parents=True, exist_ok=True)
        for name, text in [("findings.json", to_json(host, events, findings)), ("findings.md", to_markdown(host, findings)),
                           ("timeline.csv", to_csv(events, findings)), ("report.html", to_html(host, events, findings))]:
            (args.out / name).write_text(text, encoding="utf-8")
        for f in findings:
            print(f"{f.time:%Y-%m-%d %H:%M:%S}  {f.rule}  {f.severity:<8}  {f.title}")
        print(f"\n{len(findings)} findings from {len(events)} events -> {args.out}")
        return 0
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
