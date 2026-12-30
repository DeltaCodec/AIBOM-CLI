"""Tests for dependency discovery. The scanner's own environment is faked."""
import pytest

from aibom.scanner import deps


@pytest.fixture(autouse=True)
def fake_env(monkeypatch):
    monkeypatch.setattr(deps, "_pip_freeze", lambda: {
        "requests": "2.31.0", "huggingface_hub": "0.20.0", "Unrelated": "1.0",
    })


def scan(path):
    issues = []
    found = deps.scan_dependencies(str(path), issues)
    return {d.name: d for d in found}, issues


def write(path, name, text):
    target = path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


def test_declared_but_not_installed_is_reported(tmp_path):
    write(tmp_path, "requirements.txt", "torch==1.8.0\ntransformers>=4\n")
    found, issues = scan(tmp_path)
    assert found["torch"].version == "1.8.0" and not found["torch"].installed
    assert found["transformers"].version == "unknown"
    assert issues == []


def test_pin_wins_over_scanner_environment(tmp_path):
    write(tmp_path, "requirements.txt", "requests==2.25.0\n")
    assert scan(tmp_path)[0]["requests"].version == "2.25.0"


def test_installed_version_used_only_when_it_satisfies_the_range(tmp_path):
    write(tmp_path, "requirements.txt", "requests>=2.30\nhuggingface-hub<0.10\n")
    found, _ = scan(tmp_path)
    assert found["requests"].version == "2.31.0"
    assert found["huggingface_hub"].version == "unknown"


def test_requirements_syntax(tmp_path):
    write(tmp_path, "requirements.txt", (
        "-r deps/base.in\n--index-url https://example.invalid\n-e .\n"
        "a[extra]==1.0 ; python_version > '3'  # note\n"
        "b==2.0 \\\n    --hash=sha256:abc\n"
        "git+https://user:secret@example.invalid/org/c.git@v1\n"
        "never>=1; python_version < '3'\n"
        "!!! token=secret\n"
    ))
    write(tmp_path, "deps/base.in", "d==4.0\n-r ../requirements.txt\n")
    found, issues = scan(tmp_path)
    assert {n: d.version for n, d in found.items()} == {
        "a": "1.0", "b": "2.0", "c": "unknown", "d": "4.0",
    }
    assert len(issues) == 1 and "secret" not in issues[0]


def test_loose_and_pinned_declarations_merge(tmp_path):
    write(tmp_path, "requirements.txt", "torch==2.0.0\n")
    write(tmp_path, "pyproject.toml", '[project]\nname="x"\ndependencies=["torch>=1"]\n')
    assert [d.version for d in deps.scan_dependencies(str(tmp_path))] == ["2.0.0"]


def test_poetry(tmp_path):
    write(tmp_path, "pyproject.toml", (
        '[tool.poetry.dependencies]\npython="^3.10"\ntorch="1.8.0"\nflask={version="^2.0"}\n'))
    found, _ = scan(tmp_path)
    assert {n: d.version for n, d in found.items()} == {"torch": "1.8.0", "flask": "unknown"}


@pytest.mark.parametrize("text", ["not toml [", '[project]\nname="x"\ndynamic=["dependencies"]\n'])
def test_unreadable_pyproject_is_an_issue(tmp_path, text):
    write(tmp_path, "pyproject.toml", text)
    assert scan(tmp_path)[1]


def test_tool_only_pyproject_is_not_a_manifest(tmp_path):
    write(tmp_path, "pyproject.toml", "[tool.ruff]\nline-length=100\n")
    assert "Unrelated" in scan(tmp_path)[0]
