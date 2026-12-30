"""Tests for what comes first."""
import json

import pytest

from aibom.compliance.priorities import _command, _first_sentence, cve_priority, first_actions
from aibom.report import contents, describe, gaps
from aibom.scanner.deps import Dependency, scan_dependencies
from aibom.scanner.usage import mark_imported

FIX = "Upgrade to 2.0"


@pytest.mark.parametrize("severity,options,expected", [
    ("CRITICAL", {}, "act"),
    ("HIGH", {}, "soon"),
    ("CRITICAL", {"imported": False}, "soon"),
    ("CRITICAL", {"disputed": True}, "soon"),
    ("CRITICAL", {"direct": False}, "review"),                 # another package brings it in
    ("CRITICAL", {"suggestion": "No fix available"}, "review"),
    ("CRITICAL", {"dev": True}, "record"),
    ("MODERATE", {}, "review"), ("UNKNOWN", {}, "review"), ("LOW", {}, "record"),
    # Used in real attacks: comes first even when it looks minor, unless it never ships
    ("LOW", {"exploited": True, "direct": False, "suggestion": "No fix available"}, "act"),
    ("CRITICAL", {"exploited": True, "dev": True}, "record"),
])
def test_cve_priority(severity, options, expected):
    options = {"suggestion": FIX, "direct": True, "dev": False} | options
    assert cve_priority(severity, **options) == expected


def cve(severity="HIGH", to="2.0", priority="soon", **more):
    return {"severity": severity, "suggestion": f"Upgrade to {to}", "priority": priority, **more}


def test_one_action_per_package_to_the_version_that_fixes_all():
    bom = {
        "elements": [{"SPDXID": "SPDXRef-Dep-x", "name": "x", "versionInfo": "1.0", "declaredIn": ["r.txt"], "direct": True}],
        "cvesByPackage": {
            "x==1.0": [cve(to="1.9"), cve(to="1.10", summary="Remote code execution", cvssScore=9.0),
                       cve(to="3.0", priority="review")],
            "x==0.9": [cve(to="1.2")], "z==1": [cve(priority="record")],
            "npm:@a/b==1.0.0": [cve("CRITICAL", "1.0.1", "act")]}}
    urgent, x, rest = first_actions(bom)
    assert (urgent["package"], urgent["level"], urgent["command"]) == ("@a/b", "act", "npm install @a/b@1.0.1")
    assert (x["versions"], x["to"], x["flaws"], x["bigJump"]) == (["1.0", "0.9"], "1.10", 3, True)
    assert x["summary"] == "Remote code execution"
    assert x["direct"] and not urgent["direct"] and "outra biblioteca" in describe(urgent, "pt").how
    assert rest["kind"] == "indirect" and rest["count"] == 1
    assert "x (1.0, 0.9 → 1.10)" in describe(x, "pt").title and "Salto grande" in describe(x, "pt").how


def test_exploited_flaw_without_a_fix():
    bom = {"cvesByPackage": {"x==1.0": [
        {"severity": "HIGH", "suggestion": "No fix available", "priority": "act", "exploited": True}]}}
    item = describe(first_actions(bom)[0], "pt")
    assert item.title == "Substitua x (1.0)" and "ATAQUES REAIS" in item.why


def test_order_limit_and_both_languages():
    model = {"type": "ai_model", "name": "m.pkl", "filePath": "m.pkl", "tamperDetected": True,
             "inspection": {"pickleSafe": "unsafe", "pickleThreats": ["os.system"]}}
    call = {"provider": "OpenAI", "content": "personal", "file": "a.py", "line": 3,
            "personalFields": [{"field": "nome", "sensitive": False}, {"field": "laudo", "sensitive": True}]}
    bom = {"elements": [model], "llmApiCalls": [call], "cvesByPackage": {"p==1.0.0": [cve()]},
           "personalData": [{"path": "a.csv", "personalColumns": [{"column": "cpf"}], "trackedByGit": True}],
           "summary": {}}
    actions = first_actions(bom)
    assert [a["kind"] for a in actions] == [
        "unsafe_model", "tampered_model", "upgrade", "personal_sent", "personal_in_git"]
    assert actions[3]["fields"] == ["laudo", "nome"]      # sensitive first
    contradiction = {"level": "act", "kind": "lgpd", "treatment": "t", "message": "m", "article": "a"}
    indirect = {"level": "review", "kind": "indirect", "count": 4, "packages": ["a", "b", "c"]}
    for lang in ("pt", "en"):
        for a in [*actions, contradiction, indirect]:
            item = describe(a, lang)
            assert item.title and item.why and item.how
        assert contents(bom, lang) and gaps(bom, lang) == []
    bom["cvesByPackage"] = {f"p{i}==1.0.0": [cve()] for i in range(9)}
    assert len(first_actions(bom)) == 5
    assert first_actions({}) == []


def test_report_says_what_was_not_checked():
    bom = {"summary": {"cveNotChecked": {"unresolved": 2, "failed": 1}}, "scanIssues": ["x"], "elements": [],
           "llmApiCalls": [{"content": "undetermined", "provider": "OpenAI"}]}
    assert len(gaps(bom, "pt")) == 4 and "2 bibliotecas sem versão exata" in gaps(bom, "pt")[0]


@pytest.mark.parametrize("text,sentence", [
    ("## Summary\n\nA flaw in the parser lets anyone read files from the server. More here.",
     "A flaw in the parser lets anyone read files from the server"),
    ("short", ""), ("", ""),
])
def test_first_sentence(text, sentence):
    assert _first_sentence(text) == sentence


def test_compiled_requirements_say_who_asked(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "a==1\n    # via -r requirements.in\nb==1\n    # via\n    #   a\n    #   c\n"
        "c[x]==1 \\\n    --hash=sha256:0\n    # via myapp (pyproject.toml)\nd==1  # via b\ne==1\n")
    assert {d.name: d.direct for d in scan_dependencies(str(tmp_path), [])} == {
        "a": True, "b": False, "c": True, "d": False, "e": True}


def test_imports_seen_in_the_code(tmp_path):
    files = {"app/main.py": "import yaml, os\nfrom PIL import Image\n    from google.genai import types\n",
             "tests/test_a.py": "import numpy\n", "web/a.ts": "import x from '@a/b/deep'\nrequire('c')\n",
             "web/a.test.ts": "import d from 'd'\n", "scripts/x.py": "import pandas\n",
             "n.ipynb": json.dumps({"cells": [{"cell_type": "code", "source": ["import torch\n"]}]})}
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    names = ["PyYAML", "pillow", "google-genai", "torch", "numpy", "pandas", "npm:@a/b", "npm:c", "npm:d"]
    deps = [Dependency(n, "1") for n in names]
    mark_imported(str(tmp_path), deps)
    assert [d.name for d in deps if d.imported] == ["PyYAML", "pillow", "google-genai", "torch", "npm:@a/b", "npm:c"]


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
