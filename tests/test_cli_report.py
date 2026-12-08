import json
from datetime import datetime

from wintriage.artifacts import Event
from wintriage.cli import main
from wintriage.report import defang, to_html
from wintriage.rules import Finding

from conftest import HOST


def test_cli_writes_reports(tmp_path, capsys):
    assert main([str(HOST), "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "11 findings from 32 events" in out
    data = json.loads((tmp_path / "findings.json").read_text(encoding="utf-8"))
    assert data["host"] == "WS-FIN-07" and len(data["findings"]) == 11
    assert all("http://" not in json.dumps(f) for f in data["findings"])  # URLs are defanged
    assert (tmp_path / "timeline.csv").read_text(encoding="utf-8").startswith("time,source,severity")


def test_cli_time_window(tmp_path, capsys):
    assert main([str(HOST), "--start", "2026-12-03 09:30:00", "--out", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "findings.json").read_text(encoding="utf-8"))
    assert {f["rule"] for f in data["findings"]} == {"WT-002", "WT-006"}


def test_cli_errors(tmp_path, capsys):
    assert main([str(tmp_path)]) == 2
    assert "no CSV files" in capsys.readouterr().err


def test_defang():
    assert defang("certutil.exe -f http://198.51.100.200/t.zip") == "certutil.exe -f hxxp://198[.]51[.]100[.]200/t[.]zip"
    assert defang("C:\\Users\\Public\\u.exe") == "C:\\Users\\Public\\u.exe"


def test_html_escapes_artifact_content():
    e = Event(datetime(2026, 1, 1), "evtx", "<script>alert(1)</script>", "<img src=x onerror=1>", raw={})
    html = to_html("H", [e], [Finding("WT-006", "t", "critical", ["T1070.001"], e.time, "<b>x</b>", [e])])
    assert "<script>alert(1)</script>" not in html and "<img src=x" not in html and "&lt;b&gt;" in html
