"""MCP servers: what a project offers, what it uses from somebody else, and what only shows when it runs."""
import json

import pytest

from aibom import pieces
from aibom.scanner.mcp import find_mcp, origin


def scan(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / "project" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text if isinstance(text, str) else json.dumps(text), encoding="utf-8")
    return find_mcp(tmp_path / "project")


@pytest.mark.parametrize("command,args,expected", [
    ("npx", ["-y", "@playwright/mcp@latest"], ("npm", "@playwright/mcp", "latest", False)),
    ("npx", ["-y", "ynab-mcp-server@0.13.2"], ("npm", "ynab-mcp-server", "0.13.2", True)),
    ("npx", ["@modelcontextprotocol/server-slack"], ("npm", "@modelcontextprotocol/server-slack", "", False)),
    ("cmd", ["/c", "npx", "-y", "@scope/a"], ("npm", "@scope/a", "", False)),
    ("npx", ["-y", "mcp-remote", "https://mcp.linear.app/sse"], ("address", "mcp.linear.app/sse", "", None)),
    ("uvx", ["garmin-mcp==0.7.0"], ("pypi", "garmin-mcp", "0.7.0", True)),
    ("uvx", ["--system-certs", "--quiet", "elasticsearch-mcp-server"], ("pypi", "elasticsearch-mcp-server", "", False)),
    ("uvx", ["--from", "git+https://github.com/a/b@v1.2.0", "b"], ("pypi", "github.com/a/b", "v1.2.0", True)),
    ("docker", ["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/github/github-mcp-server"], ("docker", "ghcr.io/github/github-mcp-server", "", False)),
    ("docker", ["run", "-i", "mcp/time:1.0.2"], ("docker", "mcp/time", "1.0.2", True)),
    ("node", ["./dist/index.js"], ("own", "", "", None)),
    ("python", ["server.py"], ("own", "", "", None)),
    ("/opt/homebrew/bin/peekaboo", ["mcp"], ("program", "peekaboo", "", None)),
])
def test_where_a_server_comes_from(command, args, expected):
    assert origin(command, args) == expected


def test_used_in_a_configuration_with_the_names_of_the_keys_only(tmp_path):
    found = scan(tmp_path, {".mcp.json": {"mcpServers": {
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_TOKEN": "ghp_verysecret", "LOG_LEVEL": "debug"}},
        "docs": {"type": "http", "url": "https://mcp.context7.com/mcp", "headers": {"Authorization": "Bearer abc"}}}}})
    github, docs = found.servers
    assert (github.role, github.place, github.source, github.pinned, github.keys) == ("uses", "config", "@modelcontextprotocol/server-github", False, ["GITHUB_TOKEN"])
    assert (docs.kind, docs.source, docs.keys) == ("address", "mcp.context7.com/mcp", ["Authorization"])
    assert "verysecret" not in str(found) and "abc" not in str(docs)


def test_a_configuration_with_comments(tmp_path):
    found = scan(tmp_path, {".vscode/mcp.json": '{\n // tools\n "servers": {"docs": {"url": "https://mcp.example.org/mcp",},},\n}'})
    assert [s.source for s in found.servers] == ["mcp.example.org/mcp"]


@pytest.mark.parametrize("files", [
    {"package.json": {"name": "@acme/ledger-mcp"}, ".mcp.json": {"mcpServers": {"ledger": {"command": "npx", "args": ["-y", "@acme/ledger-mcp@latest"]}}}},
    {"pyproject.toml": '[project]\nname = "ledger"\n[project.scripts]\nkx = "ledger:main"\n', ".mcp.json": {"mcpServers": {"kx": {"command": "kx", "args": ["mcp"]}}}},
    {".mcp.json": {"mcpServers": {"ledger": {"command": "node", "args": ["${CLAUDE_PLUGIN_ROOT}/server.mjs"]}}}},
])
def test_the_project_itself_is_not_somebody_elses_server(tmp_path, files):
    assert not [s for s in scan(tmp_path, files).servers if s.role == "uses"]


@pytest.mark.parametrize("file,text,name,tools", [
    ("server.py", "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('tax')\n\n@mcp.tool()\ndef compute_tax(x): ...\n\n@mcp.tool(name='list_all')\ndef other(): ...\n", "tax", ["compute_tax", "list_all"]),
    ("server.py", "from mcp.server.fastmcp import FastMCP\nimport jobs\nmcp = FastMCP('ops')\nmcp.tool()(jobs.list_jobs)\n", "ops", ["list_jobs"]),
    ("server.py", "from mcp.server import Server\nfrom mcp import types\nserver = Server('docs')\nT = [types.Tool(name='search', description='d', inputSchema={})]\n", "docs", ["search"]),
    ("server.ts", 'import {McpServer} from "@modelcontextprotocol/sdk/server/mcp.js";\nconst s = new McpServer({name: "notes", version: "1"});\ns.registerTool("read_note", {}, f);\ns.tool("list_notes", f);', "notes", ["read_note", "list_notes"]),
    ("server.ts", 'import {Server} from "@modelcontextprotocol/sdk/server/index.js";\nconst TOOLS = [{name: "draw", description: "d", inputSchema: {}}];\nconst s = new Server({name: "art", version: "1"});\nfor (const t of TOOLS) add(t);', "art", ["draw"]),
    ("main.go", 'package main\nfunc main() {\n s := server.NewMCPServer("cenote", "1")\n s.AddTool(mcp.NewTool("save"), h)\n}', "cenote", ["save"]),
    ("src/server.rs", 'use rmcp::ServerHandler;\n#[tool_router]\nimpl S {\n #[tool(description = "d")]\n async fn verify(&self) {}\n}', "project", ["verify"]),
    ("src/main.rs", '#[cfg(test)]\nmod more;\nfn init() -> Value { json!({"serverInfo": {"name": NAME}}) } // mcp\n#[cfg(test)]\nmod tests {\n  // name: "fake".into()\n}', "project", []),
    ("Server.kt", 'val reply = mapOf("serverInfo" to linkedMapOf("name" to NAME)) // mcp', "project", []),
    ("Tools.java", 'class T {\n @McpTool(description = "Find one (by id)")\n public Customer findById(Long id) { return null; }\n}', "project", ["findById"]),
    ("Tools.cs", 'using ModelContextProtocol.Server;\nclass T {\n [McpServerTool, Description("d")]\n public static string Echo(string m) => m;\n}', "project", ["Echo"]),
    ("hand.py", 'def initialize():\n    return {"serverInfo": {"name": "x"}}\n\nTOOLS = [{"name": "ocr", "description": "d", "inputSchema": {}}]  # mcp\n', "project", ["ocr"]),
])
def test_offered(tmp_path, file, text, name, tools):
    offered = [s for s in scan(tmp_path, {file: text}).servers if s.role == "offers"]
    assert [(s.name, s.tools) for s in offered] == [(name, tools)]


@pytest.mark.parametrize("file,text,source", [
    ("agent.py", "from mcp import StdioServerParameters\np = StdioServerParameters(command='npx', args=['-y', '@stripe/mcp'])\n", "@stripe/mcp"),
    ("agent.py", "from langchain_mcp_adapters.client import MultiServerMCPClient\nc = MultiServerMCPClient({'maps': {'url': 'https://maps.example.com/mcp', 'transport': 'sse'}})\n", "maps.example.com/mcp"),
    ("agent.py", "from agents.mcp import MCPServerStdio\ns = MCPServerStdio(params={'command': 'uvx', 'args': ['mcp-server-git']})\n", "mcp-server-git"),
    ("agent.py", "from mcp.client.sse import sse_client\nURL = 'https://a.example.com/sse'\nc = sse_client(URL)\n", "a.example.com/sse"),
    ("agent.py", "r = client.responses.create(tools=[{'type': 'mcp', 'server_label': 'x', 'server_url': 'https://b.example.com/mcp'}])\n", "b.example.com/mcp"),
    ("agent.ts", 'const t = new StdioClientTransport({command: "npx", args: ["-y", "@notionhq/notion-mcp-server"]});', "@notionhq/notion-mcp-server"),
    ("agent.ts", 'const t = new StreamableHTTPClientTransport(new URL("https://c.example.com/mcp"));', "c.example.com/mcp"),
])
def test_used_in_the_code(tmp_path, file, text, source):
    assert [(s.role, s.place, s.source) for s in scan(tmp_path, {file: text}).servers] == [("uses", "code", source)]


def test_a_python_module_of_somebody_else_and_one_of_the_project(tmp_path):
    text = "import sys\nfrom mcp import StdioServerParameters\na = StdioServerParameters(command={}, args=['-m', '{}'])\n"
    assert [(s.role, s.source) for s in scan(tmp_path, {"a.py": text.format("'python'", "mcp_server_time")}).servers] == [("uses", "mcp-server-time")]
    assert scan(tmp_path, {"b.py": text.format("sys.executable", "app.server"), "app/server.py": "", "a.py": ""}).servers == []


def test_the_default_of_a_parameter(tmp_path):
    found = scan(tmp_path, {"a.py": "from pydantic_ai.mcp import MCPServerStdio\ndef airbnb(npx='npx'):\n    return MCPServerStdio(npx, args=['-y', '@openbnb/mcp-server-airbnb'])\n"})
    assert [s.source for s in found.servers] == ["@openbnb/mcp-server-airbnb"]


def test_servers_given_to_the_client_by_a_name(tmp_path):
    text = "from langchain_mcp_adapters.client import MultiServerMCPClient\nSERVERS = {'a': {'url': 'https://a.example.com/mcp', 'transport': 'http'}}\nc = MultiServerMCPClient(SERVERS)\n"
    assert [(s.role, s.source) for s in scan(tmp_path, {"a.py": text}).servers] == [("uses", "a.example.com/mcp")]


@pytest.mark.parametrize("file,text", [
    ("agent.py", "from mcp import StdioServerParameters\ndef start(cfg):\n    return StdioServerParameters(command=cfg.command, args=cfg.args)\n"),
    ("agent.ts", "export const open = (cfg) => new StreamableHTTPClientTransport(new URL(cfg.url));"),
])
def test_only_known_when_it_runs(tmp_path, file, text):
    assert [(s.role, s.name) for s in scan(tmp_path, {file: text}).servers] == [("open", "")]


@pytest.mark.parametrize("files", [
    {"README.md": '{"mcpServers": {"x": {"command": "npx", "args": ["a"]}}}'},
    {"docs/mcp.json": {"mcpServers": {"x": {"command": "npx", "args": ["a"]}}}},
    {"config.example.json": {"mcpServers": {"x": {"command": "npx", "args": ["a"]}}}},
    {"tests/server.py": "from fastmcp import FastMCP\nmcp = FastMCP('x')\n"},
    {"types.ts": "export interface Init { serverInfo: { name: string; version: string } } // mcp"},
    {"client.ts": "return { connected: true, serverInfo: this.serverInfo } // mcp"},
    {"playground/app.js": 'const servers = {files: {command: "npx", args: ["some-server"]}} // mcp'},
    {"client.py": "info = reply.get('serverInfo')  # mcp\n"},
    {"package.json": {"name": "x", "scripts": {"mcp": "node a.js"}}},
])
def test_not_a_server(tmp_path, files):
    assert scan(tmp_path, files).servers == []


def test_programs_that_run_models(tmp_path):
    found = scan(tmp_path, {"docker-compose.yml": "services:\n  a:\n    image: ollama/ollama:${OLLAMA_VERSION:-0.21.2}\n  b:\n    image: ${VLLM_IMAGE:-vllm/vllm-openai:${V:-latest}}\n"
                            "  d:\n    image: ghcr.io/ggml-org/llama.cpp:${TAG:?TAG must be set}\n  c:\n    image: postgres:16\n  # image: ollama/ollama\n", "Dockerfile": "FROM python:3.12\n"})
    assert [(r.name, r.image, r.version, r.pinned) for r in found.runners] == [("Ollama", "ollama/ollama", "0.21.2", True), ("vLLM", "vllm/vllm-openai", "latest", False),
                                                                               ("llama.cpp", "ghcr.io/ggml-org/llama.cpp", "", False)]


def test_in_words():
    bom = {"mcpServers": [{"name": "tax", "role": "offers", "file": "a.py", "line": 1, "tools": ["a", "b"]},
                          {"name": "web", "role": "uses", "file": "b", "line": 2, "source": "@playwright/mcp", "kind": "npm", "pinned": False, "keys": ["TOKEN"]},
                          {"name": "", "role": "open", "file": "c.py", "line": 3}]}
    assert pieces.lines(bom, "pt") == [("Oferece MCP", "tax (2 ferramentas, a, b)"), ("Usa MCP", "web (@playwright/mcp, versão não fixada, recebe TOKEN)"),
                                       ("Aceita MCP", "servidores escolhidos fora do código")]
    assert pieces.lines(bom, "en")[1] == ("Uses MCP", "web (@playwright/mcp, version not pinned, receives TOKEN)")
    assert pieces.lines({}, "en") == [] and [g["id"] for g in pieces.groups(bom, "en")] == ["offers", "uses", "open"]
