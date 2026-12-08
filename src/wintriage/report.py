"""Timeline + findings reports: JSON, Markdown, CSV timeline and a self-contained HTML page."""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone

from jinja2 import Environment, PackageLoader, select_autoescape

from . import __version__
from .artifacts import Event
from .rules import SEV, Finding, pivots


URL = re.compile(r"https?://[^\s\"']+", re.I)


def defang(text: str) -> str:
    """Defang URLs only (hxxp, [.]), leave file paths and command text readable."""
    return URL.sub(lambda m: m.group(0).replace("http", "hxxp", 1).replace(".", "[.]"), text)


def flagged(events: list[Event], findings: list[Finding]) -> dict[int, str]:
    worst: dict[int, str] = {}
    for f in findings:
        for e in f.evidence:
            if id(e) not in worst or SEV[f.severity] < SEV[worst[id(e)]]:
                worst[id(e)] = f.severity
    return worst


def timeline_rows(events: list[Event], findings: list[Finding]) -> list[dict]:
    w = flagged(events, findings)
    return [{"time": e.time.strftime("%Y-%m-%d %H:%M:%S"), "source": e.source, "summary": e.summary,
             "path": defang(e.path), "user": e.user, "severity": w.get(id(e), "")} for e in events]


def to_json(host: str, events: list[Event], findings: list[Finding]) -> str:
    return json.dumps({
        "tool": f"wintriage {__version__}", "host": host,
        "findings": [{"rule": f.rule, "title": f.title, "severity": f.severity, "attack": f.attack,
                      "time": f.time.strftime("%Y-%m-%d %H:%M:%S"), "detail": defang(f.detail)} for f in findings],
        "pivots": {k: [defang(v) for v in vs] for k, vs in pivots(findings).items()},
        "timeline": timeline_rows(events, findings),
    }, indent=2)


def to_csv(events: list[Event], findings: list[Finding]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["time", "source", "severity", "summary", "path", "user"], lineterminator="\n")
    w.writeheader()
    w.writerows(timeline_rows(events, findings))
    return buf.getvalue()


def to_markdown(host: str, findings: list[Finding]) -> str:
    lines = [f"# Triage findings: {host}", "", "| Time (UTC) | Rule | Severity | ATT&CK | Finding |", "|---|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f.time:%Y-%m-%d %H:%M:%S} | {f.rule} | {f.severity} | {', '.join(f.attack)} | "
                     f"{f.title}: {defang(f.detail)} |")
    p = pivots(findings)
    lines += ["", "## Pivots for other hosts", ""] + [f"- SHA1 `{s}`" for s in p["sha1"]] + \
             [f"- path `{x}`" for x in p["paths"]] + [f"- URL `{defang(u)}`" for u in p["urls"]]
    return "\n".join(lines) + "\n"


def to_html(host: str, events: list[Event], findings: list[Finding]) -> str:
    env = Environment(loader=PackageLoader("wintriage", "templates"), autoescape=select_autoescape(["html", "j2"]))
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEV}
    return env.get_template("report.html.j2").render(
        host=host, findings=findings, timeline=timeline_rows(events, findings), counts=counts,
        pivots={k: [defang(v) for v in vs] for k, vs in pivots(findings).items()}, defang=defang,
        version=__version__, generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        sources=sorted({e.source for e in events}), n_events=len(events))
