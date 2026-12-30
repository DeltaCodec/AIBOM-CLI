"""The report in a terminal that does not know every character."""
import os
import subprocess
import sys


def test_output_in_an_old_windows_encoding(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    env = os.environ | {"PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    for more in ([], ["--details"]):
        done = subprocess.run([sys.executable, "-c", "from aibom.cli import main; main()", "scan", str(tmp_path), "--lang", "pt", "--no-cve", "--no-pypi",
                               "--no-hub", "--output", str(tmp_path / "bom.json"), *more], capture_output=True, env=env, timeout=60)
        assert done.returncode == 0 and "FALHAS CONHECIDAS".lower().encode() in done.stdout.lower() or "não".encode("cp1252") in done.stdout.lower(), done.stderr[-500:]
