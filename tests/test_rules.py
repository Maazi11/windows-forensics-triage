from datetime import datetime

from wintriage.artifacts import Event
from wintriage.rules import (pivots, run_all, wt001_user_writable_execution, wt002_lolbin, wt003_binary_without_metadata,
                             wt007_masquerading)


def by_rule(findings):
    out = {}
    for f in findings:
        out.setdefault(f.rule, []).append(f)
    return out


def test_full_chain_is_reconstructed(events):
    f = run_all(events)
    rules = by_rule(f)
    assert [x.title for x in rules["WT-004"]] == ["Office application started a script host"]
    assert {x.title.split(": ")[1] for x in rules["WT-002"]} == {"certutil.exe", "rundll32.exe", "vssadmin.exe"}
    assert len(rules["WT-005"]) == 2 and len(rules["WT-006"]) == 2
    assert "WT-007" not in rules
    first_high = next(x for x in f if x.severity in ("high", "critical"))
    assert first_high.rule == "WT-004" and first_high.time == datetime(2026, 12, 3, 9, 14, 6)


def test_lolbin_severity_and_attack(events):
    r = {x.title.split(": ")[1]: x for x in wt002_lolbin(events)}
    assert r["rundll32.exe"].severity == "critical" and "T1003.001" in r["rundll32.exe"].attack
    assert r["certutil.exe"].severity == "high" and r["certutil.exe"].attack == ["T1105", "T1140"]
    assert r["vssadmin.exe"].attack == ["T1490"]
    # evidence is the run described by FilesLoaded (last run), not an earlier benign run
    assert r["rundll32.exe"].evidence[0].time == datetime(2026, 12, 3, 9, 22, 6)


def test_user_writable_binary_links_prefetch_run(events):
    (u,) = [x for x in wt001_user_writable_execution(events) if "u.exe" in x.detail]
    assert "Prefetch: executed 1x, last 2026-12-03 09:18:06" in u.detail
    assert {e.source for e in u.evidence} == {"amcache", "prefetch"}


def test_benign_software_is_not_high(events):
    f = run_all(events)
    noisy = [x for x in f if x.severity in ("high", "critical") and any(
        k in x.detail.lower() for k in ("chrome", "teams", "zoom", "onedrive"))]
    assert noisy == []
    zoom = [x for x in wt001_user_writable_execution(events) if "zoom" in x.detail]
    assert len(zoom) == 1 and zoom[0].severity == "low"


def test_unknown_binary_reports_odd_compile_time_and_hash(events):
    (f,) = wt003_binary_without_metadata(events, datetime(2026, 12, 4))
    assert "u.exe" in f.detail and "1992-06-19" in f.detail and "9f2c1a7e" in f.detail


def test_masquerading_rule():
    ok = Event(datetime(2026, 1, 1), "amcache", "x", r"c:\windows\system32\svchost.exe", raw={"Name": "svchost.exe"})
    bad = Event(datetime(2026, 1, 1), "amcache", "x", r"c:\programdata\svchost.exe", raw={"Name": "svchost.exe"})
    assert [f.evidence[0].path for f in wt007_masquerading([ok, bad])] == [r"c:\programdata\svchost.exe"]


def test_lolbin_without_risk_signals_is_ignored():
    raw = {"ExecutableName": "CERTUTIL.EXE", "RunCount": "40", "LastRun": "2026-12-01 10:00:00",
           "FilesLoaded": r"\VOLUME{x}\WINDOWS\SYSTEM32\CERTUTIL.EXE"}
    assert wt002_lolbin([Event(datetime(2026, 12, 1, 10), "prefetch", "x", raw=raw)]) == []


def test_pivots_collect_hash_and_paths(events):
    p = pivots(run_all(events))
    assert p["sha1"] == ["9f2c1a7e44b0d3c5e6f7a8b9c0d1e2f3a4b5c6d7"]
    assert p["paths"] == [r"c:\users\public\u.exe"]
    assert any("198.51.100.200" in u for u in p["urls"])
