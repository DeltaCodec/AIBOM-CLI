"""The MCP servers of a project, and the programs that run models on its own machines.

MCP is how an AI is given tools. "Has MCP" means three things, which are kept apart:
  offers   the project is a server: what it lets an AI do
  uses     it connects to the server of somebody else: where that one comes from, in which version, and which keys it receives
  open     it connects to servers that are only known when it runs
Nothing is run and nothing is asked on the network. The names of the keys are kept, never their values."""
from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .ai_traces import project_files, read
from .mcp_languages import LANGUAGES, answers_by_hand, described, listed, product, read_server
from .model_names import _parser
from .origins import TEST_FILE
from .walk import walk

try:
    import tomllib
except ModuleNotFoundError:          # Python 3.10
    import tomli as tomllib

OFFERS, USES, OPEN = "offers", "uses", "open"
_OWN = "own"                # started from a file of the project: the code that makes it says what it offers
_NOT_PRODUCT = re.compile(r"(?:^|/)(?:docs?|examples?|samples?|bench(?:marks?)?|evals?|testdata|schemas?|corpus|playground|demos?|recordings|\.github)/|(?:^|/)tests?\.rs$|schema\.json$|[._-](?:examples?|samples?)\.(?:json|ya?ml|toml)$|\.(?:stories|d)\.[jt]sx?$", re.I)
_SCRIPTS = re.compile(r"(?:^|/)(?:scripts?|validation)/", re.I)
_SECRET = re.compile(r"key|token|secret|passw|credential|auth|cookie|session|connection_?string|database_?url|dsn", re.I)
_CONFIG, _CODE_PY, _CODE_JS = {".json", ".jsonc", ".toml", ".yaml", ".yml"}, {".py"}, {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts"}


@dataclass
class McpServer:
    name: str
    role: str                                   # offers | uses | open
    file: str
    line: int
    place: str = "code"                         # "code" of the program | "config", for the assistant of who works on the project
    source: str = ""                            # the package, image, program or address it comes from
    kind: str = ""                              # npm | pypi | docker | program | address | local address
    version: str = ""
    pinned: bool | None = None                  # whether the version is fixed; None when that does not apply
    keys: list[str] = field(default_factory=list)         # names of the secrets it is given
    tools: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        out = {"name": self.name, "role": self.role, "place": self.place, "file": self.file, "line": self.line}
        return out | {k: v for k, v in (("source", self.source), ("kind", self.kind), ("version", self.version), ("keys", self.keys), ("tools", self.tools)) if v} | (
            {} if self.pinned is None else {"pinned": self.pinned})


@dataclass
class Runner:
    """A program that runs models on the machines of the project, such as Ollama."""
    name: str
    image: str
    version: str
    pinned: bool
    file: str
    line: int

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class Found:
    servers: list[McpServer]
    runners: list[Runner]


# ── where a server comes from ─────────────────────────────────────────────────

_EXACT = re.compile(r"v?\d+(?:\.\d+)+(?:[-+.]?\w+)*")
_RUN_NPM, _RUN_PY = {"npx", "bunx", "pnpx"}, {"uvx", "pipx", "uv"}
_TAKES_VALUE = {"-e", "--env", "-v", "--volume", "--name", "--network", "-p", "--publish", "--mount", "-u", "--user", "--env-file", "-w", "--workdir", "--entrypoint", "--platform", "--add-host", "-l", "--label"}


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _program(command: str) -> str:
    return re.split(r"[\\/]", command.strip("\"'"))[-1].lower().removesuffix(".exe").removesuffix(".cmd")


def origin(command: str, args: list[str]) -> tuple[str, str, str, bool | None]:
    """(kind, source, version, pinned) of the command that starts a server; kind "own" when it runs a file of the project."""
    name = _program(command)
    args = [str(a) for a in args]
    if name in ("cmd", "sh", "bash", "zsh", "powershell", "pwsh", "env"):
        rest = [a for a in " ".join(args).split() if not re.fullmatch(r"/\w|-\w+|\w+=\S*", a)]
        return origin(rest[0], rest[1:]) if rest else ("", "", "", None)
    if name in ("pnpm", "yarn", "bun", "npm") and args[:1] in (["dlx"], ["exec"], ["x"]):
        name, args = "npx", args[1:]
    if name in _RUN_NPM:
        wanted = _after(args, ("-p", "--package")) or _first(args)
        if wanted in ("mcp-remote", "mcp-remote@latest", "supergateway") and (url := next((a for a in args if a.startswith("http")), "")):
            return address(url)
        return _packaged("npm", wanted)
    if name in _RUN_PY:
        if name == "uv":
            if args[:2] == ["tool", "run"]:
                args = args[2:]
            elif args[:1] == ["run"]:
                given = _after(args, ("--with",))
                return _packaged("pypi", given) if given else ("own", "", "", None)
            else:
                return "own", "", "", None
        elif name == "pipx":
            args = args[1:]
        return _packaged("pypi", _after(args, ("--from", "--spec")) or _first(args, {"--python", "-p", "--with", "--index-url"}))
    if name in ("docker", "podman", "nerdctl") and "run" in args:
        return _image(_first(args[args.index("run") + 1:], _TAKES_VALUE))
    if re.fullmatch(r"py|python[\d.]*", name) and args[:1] == ["-m"] and len(args) > 1 and args[1].isidentifier() | ("." in args[1]):
        return "module", args[1], "", None
    if name in ("node", "python", "python3", "py", "deno", "bun", "tsx", "ts-node", "java", "dotnet", "go", "cargo", "ruby", "php") or re.fullmatch(r"python3?\.\d+", name):
        return "own", "", "", None
    if re.match(r"[.~$]|<|[A-Za-z]:\\.*(?:dist|build|target)|.*[\\/](?:dist|build|target)[\\/]", command):
        return "own", "", "", None
    return "program", name, "", None


def _first(args: list[str], with_value: set[str] = frozenset()) -> str:
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a in with_value:
            skip = True
        elif not a.startswith("-"):
            return a
    return ""


def _after(args: list[str], flags: tuple[str, ...]) -> str:
    for i, a in enumerate(args):
        if a in flags and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(tuple(f + "=" for f in flags if f.startswith("--"))):
            return a.partition("=")[2]
    return ""


def _packaged(kind: str, wanted: str) -> tuple[str, str, str, bool | None]:
    if not wanted or re.match(r"[.~/$]|[A-Za-z]:\\", wanted):
        return ("own", "", "", None) if wanted else ("", "", "", None)
    if "git+" in wanted or "://" in wanted or wanted.startswith("github:"):
        where = re.sub(r"^.*?(?:git\+)?(?:https?://|github:)", "", wanted)
        commit = re.search(r"[@#]([0-9a-f]{7,40}|v?\d+(?:\.\d+)+)$", where)
        return kind, re.sub(r"[@#][^/]*$", "", where).removesuffix(".git"), commit[1] if commit else "", bool(commit)
    if kind == "pypi":
        m = re.match(r"([\w.-]+)(?:\[[^\]]*\])?\s*(?:(==|@|>=|~=|<=|<|>)\s*(.+))?$", wanted)
        if not m:
            return "", "", "", None
        return kind, m[1], m[3] or "", m[2] in ("==", "@") and bool(_EXACT.fullmatch(m[3] or ""))
    at = wanted.rfind("@")
    name, version = (wanted[:at], wanted[at + 1:]) if at > 0 else (wanted, "")
    return kind, name, version, bool(_EXACT.fullmatch(version))


def _image(image: str) -> tuple[str, str, str, bool | None]:
    if not image or image.startswith("$"):
        return "", "", "", None
    name, _, digest = image.partition("@")
    head, _, tag = name.rpartition(":")
    name, tag = (head, tag) if head and "/" not in tag else (name, "")
    return "docker", name, tag or digest[:19], bool(digest or re.search(r"(?:^|-)v?\d+\.\d+\.\d+", tag))


def address(url: str) -> tuple[str, str, str, bool | None]:
    host = urlparse(url).hostname or ""
    if not host or re.search(r"[${<]", host):
        return "", "", "", None
    here = host in ("localhost", "0.0.0.0", "host.docker.internal", "::1") or host.startswith(("127.", "192.168.", "10.")) or "." not in host
    return "local address" if here else "address", host + ("" if here else urlparse(url).path.rstrip("/")), "", None


# ── who the project is ────────────────────────────────────────────────────────

def _own_names(root: Path) -> tuple[set[str], set[str]]:
    """The names of the project, its packages and its commands: a server with one of them is its own. And those of its packages alone."""
    names = {root.name}
    try:
        remote = re.search(r"url\s*=\s*\S*?[/:]([\w.-]+?)/([\w.-]+?)(?:\.git)?\s*$", (root / ".git/config").read_text(errors="replace"), re.M)
        names |= {remote[2], remote[1]} if remote else set()
    except OSError:
        pass
    around, names = names, set()
    for path, rel in project_files(root, set(), re.compile(r"^(?:package\.json|pyproject\.toml|Cargo\.toml|go\.mod|server\.json)$")):
        text = read(path)
        try:
            if path.name in ("package.json", "server.json"):
                data = json.loads(text)
                names |= {str(data.get("name", "")).rpartition("/")[2], str(data.get("name", "")), *(data["bin"] if isinstance(data.get("bin"), dict) else ())}
            elif path.name == "go.mod":
                names |= {(re.search(r"^module\s+\S*?([\w.-]+)(?:/v\d+)?\s*$", text, re.M) or ["", ""])[1]}
            else:
                data = tomllib.loads(text)
                project = data.get("project") or data.get("package") or data.get("tool", {}).get("poetry", {})
                names |= {str(project.get("name", "")), *(project.get("scripts") or ())}
        except (ValueError, AttributeError, TypeError):
            continue
    packages = {_key(n) for n in names if len(_key(n)) > 1}
    return packages | {_key(n) for n in around if len(_key(n)) > 1}, packages


def _is_own(server: McpServer, own: set[str]) -> bool:
    if server.kind in ("address", "local address"):
        host = server.source.partition("/")[0].split(".")
        return any(len(p) > 3 and any(o == _key(p) or len(p) > 3 and o.startswith(_key(p)) for o in own) for p in host[:-1])
    parts = server.source.split("/") if server.source.startswith("github.com/") else [server.source, server.source.rpartition("/")[2]]
    return any(_key(p) in own for p in parts) or server.kind == "program" and any(len(o) > 4 and _key(server.source).startswith(o) for o in own)


# ── configuration files ───────────────────────────────────────────────────────

_BLOCKS = {"mcpServers", "mcp_servers", "mcp-servers"}


def _config(text: str, suffix: str) -> object:
    if suffix == ".toml":
        return tomllib.loads(text)
    if suffix in (".yaml", ".yml"):
        return yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    try:
        return json.loads(text)
    except ValueError:
        # Comments and a last comma, as VS Code allows. An address also has "//", inside its quotes
        bare = re.sub(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*[\s\S]*?\*/', lambda m: m[1] or "", text)
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", bare))


def _blocks(data: object, file: str, depth: int = 0):
    """(name, entry) of each server of a configuration."""
    if not isinstance(data, dict) or depth > 6:
        return
    for key, value in data.items():
        if isinstance(value, dict) and (key in _BLOCKS or key == "servers" and re.search(r"mcp[^/]*\.json$", file) or key == "mcp" and re.search(r"opencode|\.json$|ya?ml$", file)):
            entries = value.get("servers") if key == "mcp" and isinstance(value.get("servers"), dict) else value
            for name, entry in entries.items():
                if isinstance(entry, dict) and (entry.get("command") or _url_of(entry)):
                    yield str(name), entry
        elif isinstance(value, list) and key in _BLOCKS:
            for entry in value:
                if isinstance(entry, dict) and entry.get("name") and (entry.get("command") or _url_of(entry)):
                    yield str(entry["name"]), entry
        elif isinstance(value, dict):
            yield from _blocks(value, file, depth + 1)


def _url_of(entry: dict) -> str:
    return next((str(entry[k]) for k in ("url", "serverUrl", "server_url", "httpUrl", "endpoint") if isinstance(entry.get(k), str)), "")


def _entry(name: str, entry: dict, file: str, line: int, place: str) -> McpServer | None:
    """The server that *entry* describes: {"command": "npx", "args": [...], "env": {...}} or {"url": ...}."""
    command, args = entry.get("command"), entry.get("args")
    if isinstance(command, list):
        command, args = (command[0] if command else ""), command[1:]
    if isinstance(command, str) and command and not isinstance(args, list):
        command, *args = command.split()
    url = re.sub(r"\$\{\w+:-([^}]*)\}", r"\1", _url_of(entry))
    if command and isinstance(command, str):
        kind, source, version, pinned = origin(command, [a for a in args if isinstance(a, (str, int))])
    elif url:
        kind, source, version, pinned = address(url)
    else:
        return None
    keys = {str(k) for part in ("env", "environment", "headers", "http_headers", "env_http_headers") for k in (entry.get(part) if isinstance(entry.get(part), dict) else ())}
    if isinstance(args, list):                                     # docker run -e GITHUB_TOKEN
        keys |= {m[1] for a in args if isinstance(a, str) and (m := re.match(r"(?:--?[\w-]+=)?([A-Z][A-Z0-9_]{3,})(?:=.*)?$", a))}
    return McpServer(name, OPEN if not kind else USES, file, line, place, source, "" if kind == "own" else kind, version, pinned, sorted(k for k in keys if _SECRET.search(k))) if kind != "own" else (
        McpServer(name, _OWN, file, line, place))


# ── code ──────────────────────────────────────────────────────────────────────

_MCP_CODE = re.compile(r"\bmcp\b|modelcontextprotocol|FastMCP|McpServer|MCPServer|MCPTools|MCPToolset|MCPClient|McpTool|ClientTransport|mcpServers|rmcp", re.I)
_CLIENTS = {"StdioServerParameters", "MCPServerStdio", "MCPServerStreamableHttp", "MCPServerStreamableHTTP", "MCPServerHTTP", "MCPServerSse", "MCPServerSSE", "MCPTools", "streamablehttp_client",
            "streamable_http_client", "sse_client", "StdioConnectionParams", "SseServerParams", "SseConnectionParams", "StreamableHTTPConnectionParams", "StreamableHTTPServerParams", "MCPServerAdapter",
            "MCPStreamableHTTPTool", "MCPStdioTool", "HostedMCPTool", "MultiServerMCPClient", "MCPClient", "McpServerParams", "StdioServerParams", "StreamableHttpServerParams", "McpWorkbench", "ClientSessionGroup"}
# {name, description, inputSchema}: how a project that registers its tools in a loop writes them
_SHAPE = {"inputSchema", "input_schema", "schema", "parameters", "params", "args", "handler", "execute", "run", "annotations", "input", "call"}
_TOOL_NAME = re.compile(r"[A-Za-z][\w.-]{2,79}")
_DEFINES = re.compile(r"(?:define|register|add|create|make|build)\w*Tool$|^tool$")
# Keys that say what an entry is for, not which server it is
_NO_NAME = re.compile(r"(?:config|params|transport|options|connection|settings|command|launch|spec|stdio|http|remote|hosted|default|server|mcp|entry|install)$", re.I)
_JS_CLIENTS = {"StdioClientTransport", "StreamableHTTPClientTransport", "SSEClientTransport", "createMCPClient", "experimental_createMCPClient", "MCPServerStdio", "MCPServerStreamableHttp", "MCPServerSSE", "hostedMcpTool",
               "MultiServerMCPClient", "Experimental_StdioMCPTransport", "MCPClient"}


def _constant(node: ast.AST | None, names: dict[str, ast.AST], depth: int = 0) -> object:
    """The value that is written in the code, or ... when it is only known later."""
    if depth > 8 or node is None:
        return ...
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Attribute) and node.attr == "executable" and _last(node.value) == "sys":
        return "python"
    if isinstance(node, ast.Name) and node.id in names:
        return _constant(names[node.id], names, depth + 1)
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_constant(x, names, depth + 1) for x in node.elts]
    if isinstance(node, ast.Dict):
        return {str(_constant(k, names, depth + 1)): _constant(v, names, depth + 1) for k, v in zip(node.keys, node.values) if k is not None}
    if isinstance(node, ast.Call):
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if name in ("getenv", "get") and len(node.args) == 2:
            return _constant(node.args[1], names, depth + 1)
    return ...


def _python(text: str, file: str, maybe: list[tuple[str, str]]) -> list[McpServer]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    names = {t.id: n.value for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    for f in walk(tree):                                                 # def create(npx="npx")
        if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = [*f.args.posonlyargs, *f.args.args]
            for a, d in [*zip(args[len(args) - len(f.args.defaults):], f.args.defaults), *zip(f.args.kwonlyargs, f.args.kw_defaults)]:
                if isinstance(d, ast.Constant) and isinstance(d.value, str):
                    names.setdefault(a.arg, d)
    out: list[McpServer] = []
    tools: list[str] = []
    added: list[str] = []
    served = ""
    at = 0
    calls: list[tuple[str, ast.Call]] = []
    entries: list[tuple[str, dict, int]] = []
    # def audited(fn): return mcp.tool()(log(fn)): the functions of the project that make a tool of another
    makers = {f.name for f in walk(tree) if isinstance(f, ast.FunctionDef) for n in walk(f) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "tool"
              and re.search(r"^_?mcp|server$", _last(n.func.value), re.I)} if ".tool(" in text else set()
    low_level = re.search(r"\bfrom mcp\.server|\bmcp\.types\b|from mcp import types", text) is not None
    for node in walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                call = d.func if isinstance(d, ast.Call) else d
                if isinstance(call, ast.Name) and (call.id in makers or isinstance(d, ast.Call) and re.search(r"tool$", call.id, re.I) and d.args and re.search(r"^(?:mcp|server)$", _last(d.args[0]), re.I)):
                    tools.append(node.name)                               # @audited, @async_tool(mcp)
                elif isinstance(call, ast.Attribute) and call.attr == "tool" and re.search(r"mcp|server|app|^tool|^ctx$", _last(call.value), re.I):
                    said = next((k.value.value for k in d.keywords if k.arg == "name" and isinstance(k.value, ast.Constant)), None) if isinstance(d, ast.Call) else None
                    first = d.args[0].value if isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant) else None
                    tools.append(str(said or first or node.name))
        elif isinstance(node, ast.Call):
            name = _last(node.func)
            if name in ("FastMCP", "Server", "MCPServer") and (name != "Server" or low_level):
                first = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "name"), None)
                value = _constant(first, names)
                served, at = value if isinstance(value, str) else served or "", at or node.lineno
            elif name == "Tool" and low_level:
                said = _constant(next((k.value for k in node.keywords if k.arg == "name"), None), names)
                tools += [said] if isinstance(said, str) else []
            elif name == "add_tool" and node.args and not _last(node.args[0]).startswith("_"):
                added += [_last(node.args[0])] if _last(node.args[0]) else []
            elif isinstance(node.func, ast.Call) and _last(node.func.func) == "tool" and node.args and _last(node.args[0]):      # mcp.tool()(list_jobs)
                (tools if re.search(r"mcp|server", _last(node.func.func.value) if isinstance(node.func.func, ast.Attribute) else "", re.I) else added).append(_last(node.args[0]))
            elif name == "tool" and isinstance(node.func, ast.Attribute) and re.search(r"mcp|server", _last(node.func.value), re.I) and node.args and _last(node.args[0]):      # mcp.tool(list_jobs)
                tools.append(_last(node.args[0]))
            elif name in _CLIENTS:
                calls.append((name, node))
        elif isinstance(node, ast.Dict):
            value = _constant(node, names)
            if isinstance(value.get("name"), str) and "description" in value and _SHAPE & set(value) and _TOOL_NAME.fullmatch(value["name"]):
                maybe.append((file, value["name"]))
            for key, entry in value.items():
                if isinstance(entry, dict) and (isinstance(entry.get("command"), str) and "args" in entry or _typed(entry)):
                    entries.append((key, entry, node.lineno))
            if _typed(value, hosted=True):
                entries.append((str(value.get("server_label") or value.get("name") or ""), value, node.lineno))
    for name, value in names.items():                                    # TOOLS = [("search", "Finds a page", {...}), ...]
        rows = [v.elts for v in value.elts if isinstance(v, ast.Tuple)] if "tool" in name.lower() and isinstance(value, (ast.List, ast.Tuple)) else []
        maybe += [(file, r[0].value) for r in rows if len(texts := [x.value for x in r if isinstance(x, ast.Constant) and isinstance(x.value, str)]) > 1 and isinstance(r[0], ast.Constant) and _TOOL_NAME.fullmatch(texts[0])]
    if at and re.search(r"FastMCP|\bmcp\b", text):
        loops = {_last(n.target) for n in walk(tree) if isinstance(n, (ast.For, ast.AsyncFor))}
        tools = [t for t in (*tools, *added) if t not in loops]
    if not at and not calls:
        at = answers_by_hand(text)
    if at or tools and re.search(r"FastMCP|mcp", text, re.I):
        out.append(McpServer(served, OFFERS, file, at or 1, tools=list(dict.fromkeys(tools))))
    seen = {line for *_, line in entries}
    said = {t for t, v in names.items() if getattr(v, "lineno", 0) in seen}          # SERVERS = {...}, given to the client by its name
    for name, entry, line in entries:
        if s := _entry(_named(name, {}), entry, file, line, "code"):
            out.append(s)
    for name, call in calls:
        inside = {n.lineno for n in walk(call) if isinstance(n, ast.Dict)}
        if inside & seen or any(isinstance(a, ast.Name) and a.id in said for a in (*call.args, *(k.value for k in call.keywords))):
            continue
        given = {k.arg: _constant(k.value, names) for k in call.keywords if k.arg}
        first = _constant(call.args[0], names) if call.args else ...
        if isinstance(given.get("params") or given.get("server_params") or given.get("connection_params"), dict):
            given = given | (given.get("params") or given.get("server_params") or given.get("connection_params"))
        if isinstance(first, str):
            given.setdefault("url" if first.startswith("http") else "command", first)
            if len(call.args) > 1:
                given.setdefault("args", _constant(call.args[1], names))
        if any(_last(n.func) in _CLIENTS for n in walk(call) if isinstance(n, ast.Call) and n is not call):
            continue                                              # MCPToolset(StdioServerParameters(...)): the one inside says it
        s = _entry(str(given["name"]) if isinstance(given.get("name"), str) else "", given, file, call.lineno, "code") if isinstance(given.get("command"), str) or _url_of(given) else None
        out.append(s or McpServer("", OPEN, file, call.lineno))
    return out


def _named(key: str, around: dict) -> str:
    """The name of a server: its key, or what the object around says when the key is a word such as "config"."""
    if key and not _NO_NAME.search(key):
        return key
    return next((v for k in ("name", "id", "label") if isinstance(v := around.get(k), str)), "")


def _last(node: ast.AST) -> str:
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _typed(entry: dict, hosted: bool = False) -> bool:
    """{"type": "http", "url": ...}: an address alone is not a server."""
    if hosted:
        return entry.get("type") in ("mcp", "mcp_tool") and bool(_url_of(entry))
    return bool(_url_of(entry)) and str(entry.get("type") or entry.get("transport") or "").replace("-", "_").lower() in ("http", "sse", "streamable_http", "streamablehttp", "mcp", "url")


def _nodes(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.named_children))


def _js_value(node, names: dict, depth: int = 0) -> object:
    if node is None or depth > 8:
        return ...
    kind = node.type
    if kind == "string" or kind == "template_string" and not any(c.type == "template_substitution" for c in node.children):
        return node.text.decode(errors="replace")[1:-1]
    if kind == "identifier":
        return _js_value(names.get(node.text.decode()), names, depth + 1)
    if kind == "array":
        return [_js_value(c, names, depth + 1) for c in node.named_children]
    if kind == "object":
        out = {}
        for p in node.named_children:
            if p.type == "pair":
                key = p.child_by_field_name("key").text.decode(errors="replace").strip("\"'`[]")
                out[key] = _js_value(p.child_by_field_name("value"), names, depth + 1)
        return out
    if kind in ("as_expression", "satisfies_expression", "parenthesized_expression", "non_null_expression"):
        return _js_value(node.named_children[0], names, depth + 1)
    if kind == "new_expression" and node.child_by_field_name("constructor").text == b"URL":
        args = node.child_by_field_name("arguments")
        return _js_value(args.named_children[0], names, depth + 1) if args and args.named_children else ...
    if kind == "binary_expression" and node.child_by_field_name("operator").text in (b"||", b"??"):
        return _js_value(node.child_by_field_name("right"), names, depth + 1)
    return ...


def _javascript(text: str, file: str, maybe: list[tuple[str, str]]) -> list[McpServer]:
    root = _parser(not file.endswith((".js", ".jsx", ".mjs", ".cjs"))).parse(text.encode()).root_node
    names, out, tools, entries, calls = {}, [], [], [], []
    served, at = "", 0
    for node in _nodes(root):
        if node.type == "variable_declarator" and (value := node.child_by_field_name("value")):
            names.setdefault(node.child_by_field_name("name").text.decode(errors="replace"), value)
    listed = "ListToolsRequestSchema" in text
    for node in _nodes(root):
        line = node.start_point[0] + 1
        if node.type == "new_expression":
            name = node.child_by_field_name("constructor").text.decode(errors="replace").rpartition(".")[2]
            args = node.child_by_field_name("arguments")
            first = args.named_children[0] if args and args.named_children else None
            if name in ("McpServer", "FastMCP") or name == "Server" and "modelcontextprotocol" in text:
                value = _js_value(first, names)
                served, at = str(value.get("name")) if isinstance(value, dict) and isinstance(value.get("name"), str) else served, at or line
            elif name in _JS_CLIENTS:
                calls.append((first, node, line))
        elif node.type == "call_expression":
            function, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
            name = function.text.decode(errors="replace").rpartition(".")[2] if function else ""
            first = args.named_children[0] if args and args.named_children else None
            if function and function.type == "member_expression" and name in ("registerTool", "tool", "addTool") and first is not None:
                value = _js_value(first, names)
                value = value.get("name") if isinstance(value, dict) else value
                owner = function.child_by_field_name("object").text.decode(errors="replace")
                if isinstance(value, str) and re.fullmatch(r"[\w./:-]{2,80}", value) and (name != "tool" or (re.search(r"server|mcp", owner, re.I) or (made := names.get(owner)) is not None and b"McpServer" in made.text[:40])):
                    tools.append(value)
            elif name in _JS_CLIENTS:
                calls.append((first, node, line))
            elif name.startswith("layer") and function.text.startswith(b"McpServer."):                # the one of Effect
                at = at or line
            elif _DEFINES.search(name) and args:
                said = next((v for a in args.named_children[:2] if isinstance(v := _js_value(a, names), str)), "")
                if _TOOL_NAME.fullmatch(said):
                    maybe.append((file, said))
        elif node.type == "object":
            value = _js_value(node, names)
            if isinstance(value.get("name"), str) and _TOOL_NAME.fullmatch(value["name"]):
                if listed and "inputSchema" in value:
                    tools.append(value["name"])
                elif "description" in value and _SHAPE & set(value):
                    maybe.append((file, value["name"]))
            for key, entry in value.items():
                if isinstance(entry, dict) and (isinstance(entry.get("command"), str) and "args" in entry or _typed(entry)):
                    entries.append((_named(key, value), entry, line, node))
            if _typed(value, hosted=True):
                entries.append((str(value.get("server_label") or value.get("name") or value.get("serverLabel") or ""), value, line, node))
    if not at and not calls:
        at = answers_by_hand(text)
    if at or tools and re.search(r"modelcontextprotocol|McpServer", text):
        out.append(McpServer(served, OFFERS, file, at or 1, tools=list(dict.fromkeys(tools))))
    done: set[tuple] = set()
    for name, entry, line, node in entries:
        if (name, str(entry)) not in done and (s := _entry(name, entry, file, line, "code")):
            done.add((name, str(entry)))
            out.append(s)
    for first, call, line in calls:
        if any(call.start_byte <= n.start_byte < call.end_byte for *_, n in entries):
            continue
        if any(c is not call and call.start_byte <= c.start_byte and c.end_byte <= call.end_byte and c.start_byte != call.start_byte for _, c, _ in calls):
            continue
        value = _js_value(first, names)
        given = value if isinstance(value, dict) else {"url": value} if isinstance(value, str) else {}
        given = given["transport"] if isinstance(given.get("transport"), dict) else given
        s = _entry(given["name"] if isinstance(given.get("name"), str) else "", given, file, line, "code") if isinstance(given.get("command"), str) or _url_of(given) else None
        out.append(s or McpServer("", OPEN, file, line))
    return out


# ── programs that run models ──────────────────────────────────────────────────

_RUNNERS = [(re.compile(p, re.I), n) for p, n in (
    (r"(?:^|/)ollama(?:/ollama)?$", "Ollama"), (r"vllm/|(?:^|/)vllm(?:-openai)?$", "vLLM"), (r"text-generation-inference$", "Text Generation Inference"), (r"text-embeddings-inference$", "Text Embeddings Inference"),
    (r"triton|tritonserver", "NVIDIA Triton"), (r"nim/|(?:^|/)nim-", "NVIDIA NIM"), (r"localai/|(?:^|/)local-ai$", "LocalAI"), (r"llama\.cpp|llama-server|(?:^|/)llama-cpp", "llama.cpp"), (r"sglang", "SGLang"), (r"lmdeploy", "LMDeploy"),
    (r"xinference", "Xinference"), (r"bentoml/|openllm", "BentoML"), (r"tensorflow/serving", "TensorFlow Serving"), (r"pytorch/torchserve", "TorchServe"), (r"infinity$", "Infinity"), (r"whisper", "Whisper"), (r"tabbyapi|tabbyml/", "Tabby"))]
_IMAGE_LINE = re.compile(r"^\s*(?:-\s+)?(?:image\s*:\s*|FROM\s+(?:--platform=\S+\s+)?)[\"']?((?:\$\{[^}\n]*(?:\{[^}\n]*\}[^}\n]*)*\}|[^\s\"'#])+)", re.M | re.I)


def _runners(text: str, file: str) -> list[Runner]:
    out = []
    for m in _IMAGE_LINE.finditer(text):
        image = m[1]
        while (plain := re.sub(r"\$\{\w+(?::?(-|\?)([^${}]*))?\}", lambda v: (v[2] or "") if v[1] == "-" else "", image)) != image:          # ${IMAGE:-vllm/vllm-openai:${VERSION:-v0.19.0}}
            image = plain
        kind, source, version, pinned = _image(re.sub(r":?\$\{?\{?\w*\}?$|:$", "", image))
        if kind and (name := next((n for p, n in _RUNNERS if p.search(source)), "")):
            out.append(Runner(name, source, version, bool(pinned), file, text.count("\n", 0, m.start(1)) + 1))
    return out


# ── the whole project ─────────────────────────────────────────────────────────

_DEPLOYS = re.compile(r"^(?:Dockerfile|Containerfile)|\.dockerfile$", re.I)


def find_mcp(project: str | Path) -> Found:
    root = Path(project).resolve()
    servers: list[McpServer] = []
    runners: list[Runner] = []
    maybe: list[tuple[str, str]] = []
    modules: set[str] = set()               # the Python modules of the project
    for path, rel in project_files(root, _CONFIG | _CODE_PY | _CODE_JS | LANGUAGES, _DEPLOYS):
        suffix = path.suffix.lower()
        if suffix == ".py":
            modules |= {_key(part) for part in rel.removesuffix(".py").split("/")}
        if TEST_FILE.search(rel) or suffix in _CODE_PY | _CODE_JS | LANGUAGES and "/templates/" in f"/{rel}" or _NOT_PRODUCT.search(rel) :
            continue
        text = read(path)
        if _DEPLOYS.search(path.name) or suffix in (".yaml", ".yml") and re.search(r"^\s*(?:-\s+)?image\s*:", text, re.M):
            runners += _runners(text, rel)
        about = bool(_MCP_CODE.search(text)) or "mcp" in rel.lower()
        if not about and not (suffix in _CODE_JS | _CODE_PY | LANGUAGES and "tool" in rel.lower()):
            continue
        try:
            if suffix in _CONFIG:
                data = _config(text, suffix)
                maybe += [(rel, name) for name in listed(data)]
                for name, entry in _blocks(data, rel):
                    line = text.count("\n", 0, m.start()) + 1 if (m := re.search(rf"[\"'\[.]?{re.escape(name)}[\"'\]]?\s*[:\]=]", text)) else 1
                    if s := _entry(name, entry, rel, line, "config"):
                        servers.append(s)
            elif suffix in _CODE_PY:
                found = _python(text, rel, maybe)
                servers += found if about else []
            elif suffix in _CODE_JS:
                if len(text) < 300 * (text.count("\n") + 1):                 # a minified file is not the project's code
                    found = _javascript(text, rel, maybe)
                    servers += found if about else []
            elif suffix in LANGUAGES:
                text = product(text, suffix)
                if not about and suffix == ".rb":
                    maybe += [(rel, name) for name in (read_server(text, suffix) or (0, "", []))[2]]
                elif about and (found := read_server(text, suffix)):
                    servers.append(McpServer(found[1], OFFERS, rel, found[0] or 1, tools=found[2]))
                maybe += [(rel, name) for name in described(text)]
        except (ValueError, yaml.YAMLError, RecursionError):
            continue
    servers = [s for s in servers if s.role == OFFERS or s.role != _OWN and s.place == "config" or s.role != _OWN and not _SCRIPTS.search(s.file)]
    out = _join(servers, root, modules)
    made = [s for s in out if s.role == OFFERS and s.place == "code"]
    named = list(dict.fromkeys(name for _, name in maybe if name not in {s.name for s in made}))
    if made and not any(s.tools for s in made) or len(made) == 1 and len(named) > 3 * len(made[0].tools):          # which server has which tool is not guessed
        made[0].tools = list(dict.fromkeys([*made[0].tools, *named]))
    return Found(out, _unique(runners))


def _join(servers: list[McpServer], root: Path, modules: set[str] = frozenset()) -> list[McpServer]:
    own, packages = _own_names(root)
    offered = [s for s in servers if s.role == OFFERS and s.place == "code"]
    own |= {_key(s.name) for s in offered if len(_key(s.name)) > 2}
    out: dict[tuple, McpServer] = {}
    # One server is often written in several files: the one that makes it, and those with its tools
    made = [s for s in offered if s.name] or offered[:1]
    for s in made:
        mine = out.setdefault((OFFERS, _key(s.name)), s)
        if mine is not s:
            mine.tools = list(dict.fromkeys(mine.tools + s.tools))
    for s in offered:
        if not any(s is m for m in made) and made:
            near = max(made, key=lambda m: len(_shared(m.file, s.file)))
            target = out[OFFERS, _key(near.name)]
            target.tools = list(dict.fromkeys(target.tools + s.tools))
    for s in servers:
        if s.role == USES:
            if _is_own(s, own) or s.kind == "module" and _key(s.source.split(".")[0]) in modules:
                if not offered and (s.kind == "address" or s.kind in ("npm", "pypi", "docker") and not {_key(s.source), _key(s.source.rpartition("/")[2])} & packages):        # a server of the same authors, whose code is not here
                    out.setdefault((USES, _key(s.source), s.place), s)
                elif s.kind == "address" and not any(not m.name or _key(m.name) in own or _key(s.name) in _key(m.name) for m in made):                     # the project is a server that its authors host
                    out.setdefault((OFFERS, _key(s.source)), McpServer(s.name, OFFERS, s.file, s.line, s.place, s.source, s.kind))
                continue
            if s.kind == "module":                                       # python -m mcp_server_time: the package has the same name
                s.kind, s.source, s.pinned = "pypi", s.source.split(".")[0].replace("_", "-"), False
            key = (USES, _key(s.source), s.place)
            if key not in out:
                out[key] = s
            else:
                out[key].keys = sorted({*out[key].keys, *s.keys})
        elif s.role == OPEN:
            out.setdefault((OPEN, s.file), s)
    for s in out.values():
        s.name = s.name or (root.name if s.role == OFFERS else s.source.rpartition("/")[2] if s.role == USES else "")
    order = {OFFERS: 0, USES: 1, OPEN: 2}
    return sorted(out.values(), key=lambda s: (order[s.role], s.place != "code", s.file, s.line))


def _shared(a: str, b: str) -> list[str]:
    out = []
    for x, y in zip(a.split("/"), b.split("/")):
        if x != y:
            break
        out.append(x)
    return out


def _unique(runners: list[Runner]) -> list[Runner]:
    out: dict[tuple, Runner] = {}
    for r in runners:
        out.setdefault((r.image, r.version), r)
    return list(out.values())
