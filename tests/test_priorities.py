"""Tests for what comes first."""
import json

import pytest

from aibom.compliance.priorities import _command, cve_priority, first_actions
from aibom.scanner.deps import scan_dependencies


@pytest.mark.parametrize("severity,suggestion,direct,dev,expected", [
    ("CRITICAL", "Upgrade to 2.0", True, False, "act"),
    ("HIGH", "Upgrade to 2.0", True, False, "act"),
    ("HIGH", "Upgrade to 2.0", False, False, "review"),        # another package brings it in
    ("HIGH", "No fix available — monitor for patches", True, False, "review"),
    ("CRITICAL", "Upgrade to 2.0", True, True, "record"),      # development only
    ("MODERATE", "Upgrade to 2.0", True, False, "review"),
    ("UNKNOWN", "Upgrade to 2.0", True, False, "review"),
    ("LOW", "Upgrade to 2.0", True, False, "record"),
])
def test_cve_priority(severity, suggestion, direct, dev, expected):
    assert cve_priority(severity, suggestion, direct, dev) == expected


def cve(severity="HIGH", to="2.0", priority="act"):
    return {"severity": severity, "suggestion": f"Upgrade to {to}", "priority": priority}


def test_one_action_per_package_to_the_version_that_fixes_all():
    bom = {
        "elements": [{"SPDXID": "SPDXRef-Dep-x", "name": "x", "versionInfo": "1.0", "declaredIn": ["r.txt"]}],
        "cvesByPackage": {
            "x==1.0": [cve(to="1.9"), cve(to="1.10"), cve(to="3.0", priority="review")],
            "npm:@a/b==1.0.0": [cve("CRITICAL", "1.0.1")], "y==1": [cve(priority="record")]}}
    critical, x, rest = first_actions(bom)
    assert rest["level"] == "review" and "1 package " in rest["title"]
    assert critical["title"] == "Upgrade @a/b from 1.0.0 to 1.0.1"
    assert critical["how"].startswith("npm install @a/b@1.0.1")
    assert x["title"] == "Upgrade x from 1.0 to 1.10" and x["how"] == "x>=1.10  in r.txt"
    assert x["detail"] == "2 serious known flaws"
    bom["cvesByPackage"] = {"x==1.0": [cve(to="2.0")], "y==0.3.1": [cve(to="0.4.0")]}
    assert all("may need changes" in a["detail"] for a in first_actions(bom))


def test_order_and_limit():
    model = {"type": "ai_model", "name": "m.pkl", "filePath": "m.pkl",
             "inspection": {"pickleSafe": "unsafe", "pickleThreats": ["os.system"]}}
    call = {"provider": "OpenAI", "content": "personal", "file": "a.py", "line": 3,
            "personalFields": [{"field": "nome", "sensitive": False}, {"field": "laudo", "sensitive": True}]}
    bom = {"elements": [model], "llmApiCalls": [call],
           "cvesByPackage": {f"p{i}==1.0.0": [cve()] for i in range(2)}}
    titles = [a["title"] for a in first_actions(bom)]
    assert titles == ["Do not load m.pkl", "Upgrade p0 from 1.0.0 to 2.0", "Upgrade p1 from 1.0.0 to 2.0",
                      "Check the personal data sent to OpenAI"]
    assert first_actions(bom)[-1]["detail"].startswith("laudo")      # sensitive first
    bom["cvesByPackage"] = {f"p{i}==1.0.0": [cve()] for i in range(9)}
    assert len(first_actions(bom)) == 5
    assert first_actions({}) == []


def flags(tmp_path, **files):
    for name, text in files.items():
        path = tmp_path / name.replace("__", "/").replace("_dot_", ".")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text if isinstance(text, str) else json.dumps(text))
    return {d.name: (d.direct, d.dev) for d in scan_dependencies(str(tmp_path), [])}


def test_npm_lock_tells_chosen_and_development_packages(tmp_path):
    lock = {"packages": {"": {"dependencies": {"a": "1"}, "devDependencies": {"b": "1"}},
                         "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0", "dev": True},
                         "node_modules/c": {"version": "1.0.0"},
                         "node_modules/c/node_modules/a": {"version": "2.0.0"}}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    found = {(d.name, d.version): (d.direct, d.dev) for d in scan_dependencies(str(tmp_path), [])}
    assert found == {("npm:a", "1.0.0"): (True, False), ("npm:b", "1.0.0"): (True, True),
                     ("npm:c", "1.0.0"): (False, False), ("npm:a", "2.0.0"): (False, False)}


def test_uv_lock_follows_what_the_project_needs(tmp_path):
    lock = """
[[package]]
name = "mine"
version = "0.1"
source = { virtual = "." }
dependencies = [{ name = "web" }]
[package.dev-dependencies]
dev = [{ name = "lint" }]
[[package]]
name = "web"
version = "1"
dependencies = [{ name = "util" }]
[[package]]
name = "util"
version = "1"
[[package]]
name = "lint"
version = "1"
dependencies = [{ name = "util" }, { name = "color" }]
[[package]]
name = "color"
version = "1"
"""
    assert flags(tmp_path, uv_dot_lock=lock) == {
        "web": (True, False), "util": (False, False), "lint": (True, True), "color": (False, True)}


def test_other_files(tmp_path):
    assert flags(
        tmp_path, requirements_dot_txt="a==1\nshared==1\n", requirements_dash_dev_dot_txt="",
        tests__requirements_dot_txt="b==1\nshared==1\n", dev__x_dot_py="",
        web__yarn_dot_lock='c@^1:\n  version "1.0.0"\n\nd@^1:\n  version "1.0.0"\n',
        web__package_dot_json={"devDependencies": {"c": "^1"}},
        poetry_dot_lock='[[package]]\nname="e"\nversion="1"\ngroups=["dev"]\n[[package]]\nname="f"\nversion="1"\ngroups=["main","dev"]\n',
    ) == {"a": (True, False), "b": (True, True), "shared": (True, False), "npm:c": (True, True),
          "npm:d": (False, False), "e": (False, True), "f": (False, False)}


@pytest.mark.parametrize("name,dev", [
    ("requirements-dev.txt", True), ("requirements/test.txt", True), ("requirements_docs.txt", True),
    ("requirements.txt", False), ("requirements/prod.txt", False), ("requirements-device.txt", False),
    ("latest/requirements.txt", False), ("examples/a/requirements.txt", True),
])
def test_development_files_by_name(tmp_path, name, dev):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x==1\n")
    dep, = scan_dependencies(str(tmp_path), [])
    assert dep.dev is dev


@pytest.mark.parametrize("name,file,command", [
    ("x", "requirements.txt", "x>=2.0"), ("x", "api/uv.lock", 'uv add "x>=2.0"'),
    ("x", "poetry.lock", 'poetry add "x>=2.0"'), ("npm:@a/b", "web/pnpm-lock.yaml", "pnpm add @a/b@2.0"),
    ("npm:x", "yarn.lock", "yarn add x@2.0"), ("npm:x", "package.json", "npm install x@2.0"),
])
def test_command_for_each_tool(name, file, command):
    assert _command(name, "2.0", file) == command
