from pathlib import Path

import pytest

from wintriage.artifacts import load_folder

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / "data" / "WS-FIN-07"


@pytest.fixture(scope="session")
def events():
    return load_folder(HOST)
