"""The libraries of a project that bring MCP with them, read from its lock files.

A project may never write "mcp" and still be able to connect to a server, because a library that it chose can: crewai > mcp.
The lock file proves which one brings it. It does not prove that a connection is made, and this does not say so."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .ai_traces import project_files, read
from .mcp import _NOT_PRODUCT, _key, _own_names, tomllib
from .origins import TEST_FILE

# The libraries that speak MCP
_SPEAKS = re.compile(r"@modelcontextprotocol/(?:sdk|client|server|core)|mcp|fastmcp|rmcp|langchain-mcp-adapters|@ai-sdk/mcp|mcp-use")
_LOCKS = re.compile(r"^(?:uv\.lock|poetry\.lock|pdm\.lock|Cargo\.lock|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock|go\.mod)$")
_GO = re.compile(r"^\s*(?:require\s+)?(github\.com/(?:modelcontextprotocol/go-sdk|mark3labs/mcp-go))\s+v[\w.+-]+(\s*//\s*indirect)?", re.M)


@dataclass
class McpLibrary:
    name: str                                   # the one that the project chose
    path: list[str]                             # from it to the one that speaks MCP; one alone when they are the same
    dev: bool                                   # only used to develop the project
    file: str

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class _Needs:
    of: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    chosen: dict[str, bool] = field(default_factory=dict)            # name -> only to develop
    own: set[str] = field(default_factory=set)                       # packages of the project itself

    def choose(self, names, dev: bool) -> None:
        for name in names:
            self.chosen[name] = self.chosen.get(name, True) and dev


def find_mcp_libraries(project: str | Path) -> list[McpLibrary]:
    root = Path(project).resolve()
    out: dict[str, McpLibrary] = {}
    for path, rel in project_files(root, set(), _LOCKS):
        if TEST_FILE.search(rel) or _NOT_PRODUCT.search(rel):
            continue
        text = read(path)
        if "mcp" not in text and "modelcontextprotocol" not in text:
            continue
        try:
            found = _go(text, rel) if path.name == "go.mod" else _paths(_needs(path, text), rel)
        except (ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError, RecursionError):
            continue
        for lib in found:
            old = out.setdefault(lib.name, lib)
            if old.dev and not lib.dev:                              # one place where it ships is enough
                out[lib.name] = lib
    own = _own_names(root)[0] if out else set()
    return sorted((x for x in out.values() if len(x.path) == 1 or _key(x.name.rpartition("/")[2]) not in own), key=lambda x: (x.dev, len(x.path) == 1, x.name))


def _paths(needs: _Needs, file: str) -> list[McpLibrary]:
    """The shortest way from each library that was chosen to one that speaks MCP."""
    out = []
    for name, dev in needs.chosen.items():
        if name in needs.own:
            continue
        queue, seen = [[name]], {name}
        while queue:
            path = queue.pop(0)
            if _SPEAKS.fullmatch(path[-1]):
                out.append(McpLibrary(name, path, dev, file))
                break
            for need in sorted(needs.of.get(path[-1], ())):
                if need not in seen:
                    seen.add(need)
                    queue.append([*path, need])
    return out


def _go(text: str, file: str) -> list[McpLibrary]:
    return [McpLibrary(m[1], [m[1]] if not m[2] else ["?", m[1]], False, file) for m in _GO.finditer(text)]


def _needs(path: Path, text: str) -> _Needs:
    return {"Cargo.lock": _cargo, "pnpm-lock.yaml": _pnpm, "yarn.lock": _yarn, "bun.lock": _bun, "uv.lock": _python, "poetry.lock": _python, "pdm.lock": _python}.get(path.name, _npm)(path, text)


def _name(requirement: str) -> str:
    return re.split(r"[\s\[<>=!~;@(]", requirement.strip(), maxsplit=1)[0].lower().replace("_", "-")


def _python(path: Path, text: str) -> _Needs:
    needs = _Needs()
    packages = tomllib.loads(text).get("package", [])
    asked: dict[str, set[str]] = defaultdict(set)                    # pydantic-ai asks for pydantic-ai-slim[mcp]
    for p in packages:
        for d in [*(p.get("dependencies") or []), *(d for g in ("optional-dependencies", "dev-dependencies") for x in (p.get(g) or {}).values() for d in x)]:
            if isinstance(d, dict):
                asked[d["name"]] |= set(d.get("extra") or [])
    for p in packages:
        name, given = p["name"], p.get("dependencies") or []
        plain = {_name(d) if isinstance(d, str) else d["name"] for d in given}
        extras = [d["name"] for g in (p.get("optional-dependencies") or {}).values() for d in g] if path.name == "uv.lock" else []
        if isinstance(p.get("source"), dict) and {"editable", "virtual", "directory"} & set(p["source"]):
            needs.own.add(name)
            needs.choose([*plain, *extras], False)
            needs.choose([d["name"] for g in (p.get("dev-dependencies") or {}).values() for d in g], True)
        needs.of[name] |= plain | {d["name"] for e in asked[name] for d in (p.get("optional-dependencies") or {}).get(e, []) if path.name == "uv.lock"}
    if path.name != "uv.lock":                                       # the others say who was chosen in pyproject.toml
        data = tomllib.loads(read(path.with_name("pyproject.toml")))
        project, poetry = data.get("project") or {}, (data.get("tool") or {}).get("poetry") or {}
        needs.choose([_name(d) for g in ([project.get("dependencies") or []], (project.get("optional-dependencies") or {}).values()) for x in g for d in x], False)
        needs.choose([_name(d) for d in poetry.get("dependencies") or {}], False)
        needs.choose([_name(d) for g in (poetry.get("group") or {}).values() for d in g.get("dependencies") or {}], True)
        needs.choose([_name(d) for g in (data.get("dependency-groups") or {}).values() for d in g if isinstance(d, str)], True)
    return needs


def _cargo(path: Path, text: str) -> _Needs:
    needs = _Needs()
    for p in tomllib.loads(text).get("package", []):
        given = {d.split()[0] for d in p.get("dependencies") or []}
        if not p.get("source"):                                      # a crate of the project
            needs.own.add(p["name"])
            needs.choose(given, False)
        needs.of[p["name"]] |= given
    return needs


_SHIPS, _DEVELOPS = ("dependencies", "optionalDependencies"), ("devDependencies",)


def _chosen(needs: _Needs, manifest: dict) -> None:
    for groups, dev in ((_SHIPS, False), (_DEVELOPS, True)):
        needs.choose([n for g in groups for n in manifest.get(g) or {}], dev)


def _with_peers(info: dict) -> set[str]:
    """What a package needs, with the peers that it cannot do without: claude-agent-sdk asks for MCP in that way."""
    optional = {n for n, m in (info.get("peerDependenciesMeta") or {}).items() if m.get("optional")} | set(info.get("optionalPeers") or ())
    return {n for g in _SHIPS for n in info.get(g) or {}} | set(info.get("peerDependencies") or {}) - optional


def _npm(path: Path, text: str) -> _Needs:
    needs = _Needs()
    for key, info in (json.loads(text).get("packages") or {}).items():
        if "node_modules/" in key:
            if info.get("link"):
                needs.own.add(key.rpartition("node_modules/")[2])
            needs.of[key.rpartition("node_modules/")[2]] |= _with_peers(info)
        else:
            _chosen(needs, info)
    return needs


def _pnpm(path: Path, text: str) -> _Needs:
    needs = _Needs()
    data = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    for manifest in (data.get("importers") or {".": data}).values():
        _chosen(needs, manifest or {})
        needs.own |= {n for g in (*_SHIPS, *_DEVELOPS) for n, v in ((manifest or {}).get(g) or {}).items() if isinstance(v, dict) and str(v.get("version", "")).startswith("link:")}
    for key, info in (data.get("snapshots") or data.get("packages") or {}).items():
        if m := re.match(r"/?(@?[^@(]+?)(?:[@(]|/\d|$)", key):
            needs.of[m[1]] |= {n for g in _SHIPS for n in (info or {}).get(g) or {}}
    return needs


def _yarn(path: Path, text: str) -> _Needs:
    needs, here, inside = _Needs(), [], False
    for line in text.splitlines():
        if re.match(r'^["\w@]', line) and line.rstrip().endswith(":"):
            here = [m[1] for part in line.rstrip(":").split(",") if (m := re.match(r'\s*"?(@?[^@"]+)@', part))]
            inside = False
        elif re.match(r"^  \S", line):
            inside = line.strip().rstrip(":") in _SHIPS
        elif inside and (m := re.match(r'^    "?(@?[^"\s:]+)"?:?\s', line)):
            for name in here:
                needs.of[name].add(m[1])
    _chosen(needs, json.loads(read(path.with_name("package.json"))))
    return needs


def _bun(path: Path, text: str) -> _Needs:
    needs = _Needs()
    data = json.loads(re.sub(r",(\s*[}\]])", r"\1", text))
    for folder in (data.get("workspaces") or {}).values():
        _chosen(needs, folder)
        needs.own |= {folder["name"]} if folder.get("name") else set()
    for key, info in (data.get("packages") or {}).items():
        needs.of[re.sub(r"^.*/(?=@)|^(?!@)(?:.*/)", "", key)] |= {n for x in info if isinstance(x, dict) for n in _with_peers(x)}
    return needs
