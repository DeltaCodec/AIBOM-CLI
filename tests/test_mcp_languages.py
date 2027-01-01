"""MCP servers written by hand, or with the libraries of languages other than Python and JavaScript."""
import pytest

from aibom.scanner.mcp import find_mcp

TOOLS = '"name": "read_page", "description": "Reads", "inputSchema": {}'
ANSWERS = [
    ("Mcp.kt", 'when (method) { "initialize" -> start()\n "tools/list" -> list() }\nput("name", "read_page"); put("description", "Reads"); put("inputSchema", x)'),
    ("Mcp.java", 'if ("initialize".equals(m)) {}\nif ("tools/list".equals(m)) {}\ntools.add(tool("read_page", "Reads a page", x));'),
    ("mcp.cpp", 'if (method == "initialize") {}\nelse if (method == "tools/list") {}\nadd({"read_page", "Reads a page"});'),
    ("mcp_w.cpp", 'if (m == L"initialize") {} else if (m == L"tools/list") { out(L"{\\"name\\":\\"read_page\\",\\"description\\":\\"Reads\\",\\"inputSchema\\":{}}"); }'),
    ("mcp.c", 'if (strcmp(method, "initialize") == 0) {} if (strcmp(method, "tools/list") == 0) {}\nconst char *t = "{\\"name\\":\\"read_page\\",\\"description\\":\\"Reads\\",\\"inputSchema\\":{}}";'),
    ("mcp.php", "<?php switch ($m) { case 'initialize': break; case 'tools/list': break; }\n$t = ['name' => 'read_page', 'description' => 'Reads', 'inputSchema' => []];"),
    ("mcp.rb", 'case m\nwhen "initialize" then 1\nwhen "tools/list" then 2\nend\nregister(name: "read_page", description: "Reads", input_schema: {})'),
    ("MCP.swift", 'switch m { case "initialize": a()\n case "tools/list": b() }\nlet t = [' + TOOLS + ']'),
    ("mcp.rs", 'match m { "initialize" => a(), "tools/list" => json!({"tools": [{' + TOOLS + '}]}) }'),
    ("Mcp.cs", 'r["serverInfo"] = info;\nadd(new ToolDef("read_page", "Reads a page"));'),
    ("mcp.py", 'def answer(method):\n    if method == "initialize": return {}\n    if method == "tools/list": return [{' + TOOLS + '}]'),
    ("mcp.js", 'if (method === "initialize") {} else if (method === "tools/list") { send([{' + TOOLS + '}]) }'),
]
LIBRARIES = [
    ("server.rb", 'require "mcp"\nclass Read < MCP::Tool\n  tool_name "read_page"\nend\nMCP::Server.new(name: "x", tools: [Read])'),
    ("App.swift", 'import MCP\nlet server = Server(\n  name: "pages",\n  version: "1")\nlet t = Tool(name: "read_page", description: "Reads")'),
    ("mcp.rs", 'use rmcp::ServerHandler;\nimpl ServerHandler for S {}\nlet t = Tool::new("read_page", "Reads", schema);'),
    ("server.py", 'from fastmcp import FastMCP\nmcp = FastMCP("x")\ndef read_page(): pass\nmcp.tool(read_page)'),
    ("server2.py", 'from fastmcp import FastMCP\nmcp = FastMCP("x")\ndef audited(fn):\n    return mcp.tool()(log(fn))\n@audited\ndef read_page(): pass'),
    ("server3.py", 'from fastmcp import FastMCP\nmcp = FastMCP("x")\n@async_tool(mcp)\ndef read_page(): pass'),
]

ANNOTATED = [
    ("Quarkus.java", 'import io.quarkiverse.mcp.server.Tool;\nclass T {\n  @Tool(description = "Reads (all)", annotations = @Annotations(readOnlyHint = true))\n  @Blocking\n  public List<String> readPage(String url) {}\n}'),
    ("Spring.java", 'import org.springframework.ai.mcp.annotation.McpTool;\nclass T {\n  @McpTool(description = "Reads", annotations = @McpTool.McpAnnotations(readOnlyHint = true))\n  String readPage(String url) {}\n}'),
    ("Ide.kt", 'import com.intellij.mcpserver.annotations.McpTool\nclass T {\n  @McpTool\n  @McpDescription("""Reads (a "page")""")\n  suspend fun readPage(url: String): String = ""\n}'),
]


@pytest.mark.parametrize("file,text", ANNOTATED, ids=lambda v: v if len(v) < 14 else "")
def test_methods_with_an_annotation(tmp_path, file, text):
    assert [(s.role, s.tools) for s in servers(tmp_path, {file: text})] == [("offers", ["readPage"])]


def test_tools_in_a_list_of_rows(tmp_path):
    text = 'TOOLS = [("read_page", "Reads", {}), ("find", "Finds", {})]\ndef answer(method):\n    if method == "initialize": return {}\n    if method == "tools/list": return [dict(name=n) for n, d, p in TOOLS]'
    assert [s.tools for s in servers(tmp_path, {"mcp.py": text})] == [["read_page", "find"]]


def servers(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return find_mcp(tmp_path).servers


@pytest.mark.parametrize("file,text", ANSWERS + LIBRARIES, ids=lambda v: v if len(v) < 14 else "")
def test_a_server_and_its_tools(tmp_path, file, text):
    assert [(s.role, s.tools) for s in servers(tmp_path, {file: text})] == [("offers", ["read_page"])]


@pytest.mark.parametrize("file,text", [
    ("client.py", 'import mcp\nsend({"method": "initialize", "params": {"clientInfo": {}}})\nsend({"method": "tools/list"})'),
    ("client.rs", 'json!({"method":"initialize","params":{"clientInfo":{}}}); json!({"method":"tools/list"}); let s = v["result"]["serverInfo"]["name"] == "x"; // mcp'),
    ("Http.swift", 'let server = Server(name: "web")  // mcp'),
    ("Queue.java", 'queue.add("jobs", "mcp");'),
])
def test_what_is_not_a_server(tmp_path, file, text):
    assert [s for s in servers(tmp_path, {file: text}) if s.role == "offers"] == []


def test_laravel(tmp_path):
    found = servers(tmp_path, {"routes/ai.php": "<?php use Laravel\\Mcp\\Facades\\Mcp;\nMcp::local('pages', Pages::class);",
                               "app/Mcp/ReadPage.php": "<?php use Laravel\\Mcp\\Server\\Tool;\nfinal class ReadPage extends Tool\n{}",
                               "app/Mcp/Find.php": "<?php use Laravel\\Mcp\\Server\\Tool;\nclass Find extends Tool\n{ protected string $name = 'find_page'; }"})
    assert [(s.role, sorted(s.tools)) for s in found] == [("offers", ["find_page", "read-page"])]


def test_tools_in_a_file_of_data(tmp_path):
    found = servers(tmp_path, {"mcp.rs": 'match m { "initialize" => a(), "tools/list" => TOOLS }', "static/mcp-tools.json": "[{" + TOOLS + "}]"})
    assert [s.tools for s in found] == [["read_page"]]


def test_a_server_of_the_same_authors_with_no_code_here_is_one_that_is_used(tmp_path):
    found = servers(tmp_path, {"package.json": '{"name": "acme-skills"}', ".mcp.json": '{"mcpServers": {"acme": {"type": "http", "url": "https://mcp.acme.com/mcp"}}}'})
    assert [(s.role, s.source) for s in found] == [("uses", "mcp.acme.com/mcp")]
