"""Tests for model references in code."""
from aibom.scanner.code_scanner import scan_code_refs


def test_file_names_and_local_paths_are_not_hub_models(tmp_path):
    (tmp_path / "a.py").write_text(
        "hf_hub_download('org/model', 'README.md')\nhf_hub_download(r, filename='weights.bin')\n"
        "X.from_pretrained('/models/x')\nX.from_pretrained('org/other')\n")
    models, _ = scan_code_refs(str(tmp_path))
    assert {(m.name, m.source) for m in models} == {
        ("org/model", "huggingface"), ("/models/x", "local"), ("org/other", "huggingface")}
