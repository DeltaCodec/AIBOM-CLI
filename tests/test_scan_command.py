"""In-process tests for `veribom scan`: verdicts, exit codes and output files."""
import json
from unittest.mock import MagicMock

import pytest
import requests
from click.testing import CliRunner
from spdx_python_model import v3_0_1 as spdx3

from aibom.cache import DiskCache
from aibom.cli import main
from aibom.compliance import cve


@pytest.fixture(autouse=True)
def offline(tmp_path, monkeypatch):
    """No network, no shared cache, and a clean working directory."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    monkeypatch.setattr("aibom.cache._ROOT", tmp_path / "cache")
    monkeypatch.setattr(cve, "osv_cache", DiskCache("osv", 60))
    monkeypatch.setattr(cve, "vuln_cache", DiskCache("vulns", 60))
    for method in ("get", "post"):
        monkeypatch.setattr(requests, method, MagicMock(side_effect=requests.ConnectionError))
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    return project


def scan(*args):
    return CliRunner().invoke(main, ["scan", ".", "--no-hub", "--no-cache", *args])


def test_unreachable_osv_is_not_compliant(offline):
    (offline / "requirements.txt").write_text("requests==2.25.0\n")
    assert "INCOMPLETE CHECK" in scan("-o", "bom.json", "--lang", "en").output
    result = scan("-o", "bom.json", "--details")
    assert "NOT VERIFIED" in result.output and "lookup failed" in result.output
    assert json.loads((offline / "bom.json").read_text())["summary"]["totalDependencies"] == 1


@pytest.mark.parametrize("threshold,code", [
    (None, 0), ("action-required", 0), ("needs-attention", 0), ("not-verified", 1),
])
def test_fail_on(offline, threshold, code):
    (offline / "requirements.txt").write_text("requests==2.25.0\n")
    args = ["--fail-on", threshold] if threshold else []
    result = scan("-q", "-o", "bom.json", *args)
    assert result.exit_code == code
    assert (offline / "bom.json").exists()


def test_flags_win_over_config(offline):
    (offline / "requirements.txt").write_text("")
    (offline / "aibom.yaml").write_text("output:\n  path: config.json\n")
    scan("-q", "-o", "flag.json")
    assert (offline / "flag.json").exists() and not (offline / "config.json").exists()
    scan("-q", "--output-dir", "out")
    assert list((offline / "out").glob("aibom-*.json")) and not (offline / "config.json").exists()
    scan("-q")
    assert (offline / "config.json").exists()


def test_spdx_export_is_readable_by_the_official_model(offline):
    (offline / "requirements.txt").write_text("requests==2.25.0\nPyYAML>=5\n")
    (offline / "aibom.yaml").write_text(
        "datasets:\n  - {name: customer emails, license: CC-BY-4.0, version: 1.1, gdpr_relevant: true}\n"
        "models:\n  - {name: org/bert, license: Apache-2.0}\n")
    assert scan("-q", "-o", "bom.json", "--spdx", "out.spdx.json").exit_code == 0

    objects = spdx3.SHACLObjectSet()
    with (offline / "out.spdx.json").open("rb") as fh:
        spdx3.JSONLDDeserializer().read(fh, objects)
    assert not objects.link()    # every reference points to an element in the file
    names = {o.name for o in objects.foreach_type("software_Package") if o.name}
    assert {"project", "requests", "PyYAML", "org/bert", "customer emails"} <= names


def test_report_language(offline, monkeypatch):
    (offline / "requirements.txt").write_text("requests==2.25.0\n")
    monkeypatch.setenv("LC_ALL", "pt_BR.UTF-8")
    assert "VERIFICAÇÃO INCOMPLETA" in scan("-o", "b.json").output
    (offline / "aibom.yaml").write_text("language: en\n")
    assert "INCOMPLETE CHECK" in scan("-o", "b.json").output
    assert "VERIFICAÇÃO INCOMPLETA" in scan("-o", "b.json", "--lang", "pt").output


def test_unreadable_list_is_not_an_empty_one(offline):
    (offline / "requirements.txt").write_text("%%%\n" * 3)
    output = scan("-o", "b.json", "--lang", "pt").output
    assert "NÃO CONSEGUI LER: requirements.txt" in output
    assert json.loads((offline / "b.json").read_text())["scanIssues"] == [
        "requirements.txt: a requirement could not be parsed (3 times)"]


def test_one_version_everywhere():
    import re
    from pathlib import Path

    from aibom import __version__
    project = (Path(__file__).parent.parent / "pyproject.toml").read_text()
    assert re.search(r'^version = "(.+)"', project, re.M)[1] == __version__


def test_settings_of_the_current_folder_are_not_of_another_project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "here").mkdir()
    (tmp_path / "other").mkdir()
    (tmp_path / "here/aibom.yaml").write_text("project:\n  name: here\n")
    monkeypatch.chdir(tmp_path / "here")
    args = ["scan", str(tmp_path / "other"), "--no-hub", "--no-cache", "--no-cve", "--no-pypi", "-o", str(tmp_path / "b.json")]
    CliRunner().invoke(main, args)
    assert json.loads((tmp_path / "b.json").read_text())["name"] == "AI-BOM: other v0.0.0"
    CliRunner().invoke(main, [*args, "-c", "aibom.yaml"])                # the default name: still the one of the project
    assert json.loads((tmp_path / "b.json").read_text())["name"] == "AI-BOM: other v0.0.0"
    CliRunner().invoke(main, [*args, "-c", str(tmp_path / "here/aibom.yaml")])
    assert "here" in json.loads((tmp_path / "b.json").read_text())["name"]


def test_mcp_servers_reach_every_output(offline):
    (offline / "docker-compose.yml").write_text("services:\n  a:\n    image: ollama/ollama:0.21.2\n")
    (offline / ".mcp.json").write_text(json.dumps({"mcpServers": {"web": {"command": "npx", "args": ["-y", "@playwright/mcp@latest"], "env": {"WEB_TOKEN": "secret-value"}}}}))
    result = scan("-o", "bom.json", "--spdx", "out.spdx.json", "--lang", "en")
    assert "Uses MCP: web (@playwright/mcp, version not pinned" in " ".join(result.output.split())
    bom = json.loads((offline / "bom.json").read_text())
    assert bom["mcpServers"][0]["keys"] == ["WEB_TOKEN"] and bom["modelRunners"][0]["name"] == "Ollama"
    assert "secret-value" not in (offline / "bom.json").read_text() + (offline / "out.spdx.json").read_text() + result.output
    objects = spdx3.SHACLObjectSet()
    with (offline / "out.spdx.json").open("rb") as fh:
        spdx3.JSONLDDeserializer().read(fh, objects)
    assert not objects.link()
    urls = {p.software_packageUrl for p in objects.foreach_type(spdx3.software_Package)}
    assert {"pkg:npm/%40playwright/mcp", "pkg:docker/ollama/ollama@0.21.2"} <= urls
