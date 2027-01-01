"""MCP that a project has only because a library brings it: the lock file says which one, and no more than that."""
import json

import pytest

from aibom import pieces
from aibom.scanner.mcp_libraries import find_mcp_libraries

UV = '''[[package]]
name = "shop"
version = "0.1"
source = { virtual = "." }
dependencies = [{ name = "crewai" }, { name = "pydantic-ai" }, { name = "requests" }]
[package.dev-dependencies]
dev = [{ name = "inspect-tool" }]
[[package]]
name = "crewai"
version = "1.0"
dependencies = [{ name = "mcp" }]
[[package]]
name = "pydantic-ai"
version = "1.0"
dependencies = [{ name = "pydantic-ai-slim", extra = ["mcp"] }]
[[package]]
name = "pydantic-ai-slim"
version = "1.0"
[package.optional-dependencies]
mcp = [{ name = "mcp" }]
other = [{ name = "fastmcp" }]
[[package]]
name = "inspect-tool"
version = "1.0"
dependencies = [{ name = "mcp" }]
[[package]]
name = "mcp"
version = "1.0"
[[package]]
name = "requests"
version = "2.0"
'''


def found(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / "project" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text if isinstance(text, str) else json.dumps(text))
    return [(" > ".join(x.path), x.dev) for x in find_mcp_libraries(tmp_path / "project")]


def test_uv_with_extras_and_development(tmp_path):
    assert found(tmp_path, {"uv.lock": UV}) == [("crewai > mcp", False), ("pydantic-ai > pydantic-ai-slim > mcp", False), ("inspect-tool > mcp", True)]


def test_poetry(tmp_path):
    lock = '[[package]]\nname = "openai-agents"\nversion = "1"\n[package.dependencies]\nmcp = ">=1"\n[[package]]\nname = "mcp"\nversion = "1"\n'
    assert found(tmp_path, {"poetry.lock": lock, "pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.11"\nopenai-agents = "*"\n'}) == [("openai-agents > mcp", False)]


def test_cargo_ignores_the_crates_of_the_project(tmp_path):
    lock = ('[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["core", "goose 1.0.0"]\n[[package]]\nname = "core"\nversion = "0.1.0"\ndependencies = ["serde"]\n'
            '[[package]]\nname = "goose"\nversion = "1.0.0"\nsource = "registry"\ndependencies = ["rmcp"]\n[[package]]\nname = "rmcp"\nversion = "1.0.0"\nsource = "registry"\n')
    assert found(tmp_path, {"Cargo.lock": lock}) == [("goose > rmcp", False)]


@pytest.mark.parametrize("files", [
    {"package-lock.json": {"packages": {"": {"name": "web", "devDependencies": {"shadcn": "1"}}, "node_modules/shadcn": {"version": "1.0.0", "dependencies": {"@modelcontextprotocol/sdk": "1"}},
                                        "node_modules/@modelcontextprotocol/sdk": {"version": "1.0.0"}}}},
    {"pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .:\n    devDependencies:\n      shadcn:\n        specifier: ^1\n        version: 1.0.0(react@19.0.0)\n"
                       "snapshots:\n  shadcn@1.0.0(react@19.0.0):\n    dependencies:\n      '@modelcontextprotocol/sdk': 1.0.0\n  '@modelcontextprotocol/sdk@1.0.0': {}\n"},
    {"yarn.lock": 'shadcn@^1:\n  version "1.0.0"\n  dependencies:\n    "@modelcontextprotocol/sdk" "^1"\n\n"@modelcontextprotocol/sdk@^1":\n  version "1.0.0"\n', "package.json": {"name": "web", "devDependencies": {"shadcn": "^1"}}},
    {"bun.lock": '{"lockfileVersion": 1, "workspaces": {"": {"name": "web", "devDependencies": {"shadcn": "^1",},},}, "packages": {"shadcn": ["shadcn@1.0.0", "", {"dependencies": {"@modelcontextprotocol/sdk": "1"}}, "sha"],}}'},
])
def test_every_javascript_lock(tmp_path, files):
    assert found(tmp_path, files) == [("shadcn > @modelcontextprotocol/sdk", True)]


@pytest.mark.parametrize("optional", [False, True])
def test_a_peer_counts_when_it_is_required(tmp_path, optional):
    agent = {"version": "1.0.0", "peerDependencies": {"@modelcontextprotocol/sdk": "1"}, "peerDependenciesMeta": {"@modelcontextprotocol/sdk": {"optional": optional}}}
    lock = {"packages": {"": {"name": "web", "dependencies": {"agent-sdk": "1"}}, "node_modules/agent-sdk": agent, "node_modules/@modelcontextprotocol/sdk": {"version": "1.0.0"}}}
    assert found(tmp_path, {"package-lock.json": lock}) == ([] if optional else [("agent-sdk > @modelcontextprotocol/sdk", False)])


def test_go_says_only_that_another_one_brought_it(tmp_path):
    assert found(tmp_path, {"go.mod": "module x\nrequire (\n\tgithub.com/mark3labs/mcp-go v0.40.0 // indirect\n)\n"}) == [("? > github.com/mark3labs/mcp-go", False)]


def test_nothing_without_proof(tmp_path):
    assert found(tmp_path, {"requirements.txt": "crewai\n", "docs/uv.lock": UV, "uv.lock": '[[package]]\nname = "requests"\nversion = "2"\n', "package-lock.json": "{broken mcp"}) == []


def test_in_words():
    bom = {"mcpLibraries": [{"name": "crewai", "path": ["crewai", "mcp"], "dev": False, "file": "uv.lock"}, {"name": "mcp", "path": ["mcp"], "dev": True, "file": "uv.lock"}]}
    assert pieces.lines(bom, "pt") == [("MCP nas bibliotecas", "crewai (traz mcp) · mcp (instalada, sem uso visto no código, só para desenvolver)")]
    # The code already shows the use: the library itself says nothing new, the other one does
    bom["mcpServers"] = [{"name": "a", "role": "offers", "place": "code", "file": "a.py", "line": 1}]
    assert pieces.lines(bom, "en")[1:] == [("MCP in the packages", "crewai (brings mcp)")]
