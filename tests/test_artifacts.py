import csv
from datetime import datetime

import pytest

from wintriage.artifacts import detect_kind, executable_path, load_csv, load_folder, parse_time, to_events


def test_detect_kind_by_required_columns():
    assert detect_kind(["ExecutableName", "RunCount", "LastRun", "FilesLoaded", "Extra"]) == "prefetch"
    assert detect_kind(["TimeCreated", "EventId", "Channel", "MapDescription"]) == "evtx"
    with pytest.raises(ValueError, match="does not look like"):
        detect_kind(["a", "b"])


def test_parse_time_formats():
    assert parse_time("2026-12-03 09:18:06") == datetime(2026, 12, 3, 9, 18, 6)
    assert parse_time("2026-12-03T09:18:06.1234567Z") == datetime(2026, 12, 3, 9, 18, 6, 123456)
    assert parse_time("") is None
    with pytest.raises(ValueError):
        parse_time("03/12/2026")


def test_executable_path_from_files_loaded():
    row = {"ExecutableName": "U.EXE", "FilesLoaded": r"\VOLUME{x}\USERS\PUBLIC\U.EXE, \VOLUME{x}\WINDOWS\SYSTEM32\WININET.DLL"}
    assert executable_path(row) == r"C:\USERS\PUBLIC\U.EXE"
    assert executable_path({"ExecutableName": "X.EXE", "FilesLoaded": ""}) == ""


def test_prefetch_rows_expand_to_one_event_per_run():
    rows = [{"ExecutableName": "A.EXE", "RunCount": "3", "LastRun": "2026-12-03 10:00:00",
             "PreviousRun0": "2026-12-02 10:00:00", "PreviousRun1": "", "FilesLoaded": ""}]
    ev = to_events("prefetch", rows)
    assert [e.summary.split(" (")[1].split(",")[0] for e in ev] == ["last run", "earlier run"]


def test_folder_loads_all_three_tools_sorted(events):
    assert {e.source for e in events} == {"prefetch", "amcache", "evtx"}
    assert [e.time for e in events] == sorted(e.time for e in events)
    assert len(events) == 32


def test_extra_columns_and_bom_are_tolerated(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("\ufeffTimeCreated,EventId,Channel,MapDescription,NewColumn\n2026-12-03 01:00:00,1102,Security,cleared,z\n",
                 encoding="utf-8")
    kind, rows = load_csv(p)
    assert kind == "evtx" and rows[0]["NewColumn"] == "z"


def test_empty_folder_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_folder(tmp_path)
