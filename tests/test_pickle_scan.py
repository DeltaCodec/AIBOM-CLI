"""Tests for static pickle scanning. Payloads are written, never loaded."""
import collections
import io
import os
import pickle
import zipfile

import pytest

from aibom.scanner.model_inspector import inspect_model_dir
from aibom.scanner.models import scan_models
from aibom.scanner.pickle_scan import scan_bytes, scan_pickle


class Evil:
    def __reduce__(self):
        return os.system, ("true",)


class Custom:
    pass


def evil(protocol=4):
    return pickle.dumps(Evil(), protocol=protocol)


SAFE = pickle.dumps(collections.OrderedDict(a=[1, "x"], b={2.0}), protocol=4)


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_os_system_detected_in_every_protocol(protocol):
    status, findings = scan_bytes(evil(protocol))
    assert status == "unsafe"
    assert findings == [f"{os.system.__module__}.system"]


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_plain_data_is_safe(protocol):
    data = {"w": [1, 2.5, "s", None], "o": collections.OrderedDict(x=(1, 2))}
    assert scan_bytes(pickle.dumps(data, protocol=protocol)) == ("safe", [])


def test_memoised_names_are_resolved():
    # The strings are stored in the memo and popped before being used
    raw = (b"\x80\x04\x8c\x05posix\x940\x8c\x06system\x940h\x00h\x01\x93"
           b"\x8c\x04true\x85R.")
    assert scan_bytes(raw) == ("unsafe", ["posix.system"])


def test_computed_names_are_not_cleared():
    # A decoy string is pushed and popped, so the top of the stack is not the last string
    raw = b"\x80\x04\x8c\x05posix\x8c\x06system\x8c\x01x0\x93."
    assert scan_bytes(raw)[0] == "unverified"


def test_unknown_global_is_unverified():
    status, findings = scan_bytes(pickle.dumps(Custom()))
    assert status == "unverified" and findings[0].endswith(".Custom")


def test_truncated_pickle():
    assert scan_bytes(SAFE[:-3])[0] == "skipped"
    assert scan_bytes(evil()[:-1])[0] == "unsafe"    # runs before the missing STOP


def test_payload_after_first_pickle():
    assert scan_bytes(SAFE + evil())[0] == "unsafe"


@pytest.mark.parametrize("name", ["m.pkl", "m.bin", "m.pt", "m.joblib"])
def test_raw_and_zip_files(tmp_path, name):
    raw = tmp_path / name
    raw.write_bytes(evil())
    assert scan_pickle(raw)[0] == "unsafe"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/a/data.pkl", SAFE)
        zf.writestr("archive/data.pkl", evil())
    raw.write_bytes(buf.getvalue())
    assert scan_pickle(raw)[0] == "unsafe"


def test_non_pickle_bin_is_ignored(tmp_path):
    f = tmp_path / "ggml.bin"
    f.write_bytes(b"lmgg" + bytes(64))
    assert scan_pickle(f) == (None, [])


def test_worst_file_decides_for_a_model_dir(tmp_path):
    (tmp_path / "config.json").write_text('{"model_type": "bert"}')
    (tmp_path / "a.pkl").write_bytes(evil())
    (tmp_path / "b.pkl").write_bytes(SAFE)
    (tmp_path / "c.bin").write_bytes(SAFE)
    assert inspect_model_dir(tmp_path).pickle_safe == "unsafe"


def test_files_without_config_are_scanned(tmp_path):
    (tmp_path / "ok.pkl").write_bytes(SAFE)
    (tmp_path / "bad.pkl").write_bytes(evil())
    statuses = {m.name: m.inspection.pickle_safe for m in scan_models(str(tmp_path))}
    assert statuses == {"ok.pkl": "safe", "bad.pkl": "unsafe"}
