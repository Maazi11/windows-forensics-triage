import importlib.util
import filecmp

from conftest import HOST, ROOT


def test_committed_artifacts_match_generator(tmp_path):
    spec = importlib.util.spec_from_file_location("gen", ROOT / "scripts" / "generate_artifacts.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    gen.main(tmp_path)
    for p in HOST.glob("*.csv"):
        assert filecmp.cmp(p, tmp_path / p.name, shallow=False), p.name
